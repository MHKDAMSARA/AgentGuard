"""ag watch - attach the guard to an already-running process.

No hook or plugin is needed: the process watcher follows the target's child
processes (any AI tool: Claude Code, Codex, opencode, a VS Code terminal, ...)
and, in enforce mode (default), kills a child process whose command line
matches a block rule. Best effort (polling), not a kernel boundary.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import runner, scanner, snapshot, state, procs
from .dashboard import DashboardServer
from .events import EventLog, count_decisions, iso_now, read_session_events
from .monitor import Monitor
from .policy import PolicyError, load_policy

DEFAULT_PORT = state.DEFAULT_PORT

# image names of common AI coding tools (used by --auto)
AUTO_NAMES = {
    "claude.exe", "claude-code.exe", "codex.exe", "opencode.exe", "opencode-cli.exe",
    "aider.exe", "goose.exe", "cursor.exe", "windsurf.exe", "cline.exe", "roo-code.exe",
}


def _same_name(proc_name: str, wanted: str) -> bool:
    n = (proc_name or "").lower()
    w = (wanted or "").lower()
    if not w.endswith(".exe"):
        w += ".exe"
    return n == w


def resolve_targets(pid: int | None = None, name: str | None = None,
                    auto: bool = False) -> list[tuple[int, str]]:
    """Find running processes to watch. Returns [(pid, image_name), ...]."""
    if not procs.IS_WINDOWS:
        raise ValueError("ag watch is Windows-only (process enumeration uses Win32 APIs)")
    proc_list = procs.iter_processes()
    if pid is not None:
        for p in proc_list:
            if int(p["pid"]) == int(pid):
                return [(int(p["pid"]), p.get("name") or "")]
        raise ValueError("no running process with pid %s" % pid)
    if name:
        hits = [(int(p["pid"]), p.get("name") or "") for p in proc_list
                if _same_name(p.get("name") or "", name)]
        if hits:
            return hits
        raise ValueError("no running process named '%s' - check Task Manager / `ag watch --auto`" % name)
    if auto:
        hits = [(int(p["pid"]), p.get("name") or "") for p in proc_list
                if (p.get("name") or "").lower() in AUTO_NAMES]
        if hits:
            return hits
        raise ValueError("no known AI agent process is running (start your agent first, "
                         "or use --pid / --name)")
    raise ValueError("give --pid, --name or --auto")


def describe_targets(targets) -> str:
    return ", ".join("%s (pid %s)" % (name or "?", pid) for pid, name in targets)


def watch_session(targets, project, home=None, port: int = DEFAULT_PORT,
                  dashboard: bool = True, scan: bool = True, quiet: bool = False,
                  enforce: bool = True, task: str | None = None,
                  scope: list[str] | None = None) -> dict:
    home = state.ensure_dirs(home or state.ag_home())
    project = runner.validate_project(project)
    if not targets:
        raise ValueError("no target process to watch")
    roots = [int(pid) for pid, _name in targets]

    try:
        policy, policy_source = load_policy(project, home)
    except PolicyError as exc:
        raise ValueError("policy error: %s" % exc)

    scope_roots: list[Path] = []
    if scope:
        for s in scope:
            sp = Path(s).expanduser().resolve()
            if not sp.exists():
                raise ValueError("scope path does not exist: %s" % sp)
            scope_roots.append(sp)
    else:
        scope_roots = [project]

    sid = state.new_session_id()
    sdir = state.session_dir(home, sid)
    sdir.mkdir(parents=True, exist_ok=True)
    log = EventLog(home, sid)
    started = iso_now()
    t0 = time.time()
    meta = {
        "id": sid, "status": "running", "mode": "watch", "project": str(project),
        "command": "(attached) " + describe_targets(targets),
        "started": started, "pid": os.getpid(), "policy_source": policy_source,
        "target_pids": roots, "enforce": enforce,
        "task": task or "", "scope": [str(p) for p in scope_roots],
    }
    state.write_json(state.session_file(home, sid), meta)
    log.emit("session", target=str(project), decision="info",
             reason="Watch session started (attached to %s)" % describe_targets(targets))

    snap = state.snapshot_dir(home, sid)
    try:
        manifest = snapshot.take_snapshot(project, snap)
        meta["snapshot"] = {"files": len(manifest.get("files", {}))}
        log.emit("snapshot", target="snapshot", decision="info",
                 reason="Pre-attach snapshot saved (%d files)" % len(manifest.get("files", {})))
    except Exception as exc:
        meta["snapshot"] = {"error": str(exc)}
        log.emit("system", target="snapshot", decision="alert", reason="Snapshot failed: %s" % exc)

    dash: DashboardServer | None = None
    if dashboard:
        try:
            dash = DashboardServer(home, sid, port).start()
            meta["dashboard_url"] = dash.view_url
        except Exception as exc:
            log.emit("system", target="dashboard", decision="alert",
                     reason="Dashboard could not start: %s" % exc)
    state.write_json(state.session_file(home, sid), meta)
    state.write_active(home, {"session": sid, "pid": os.getpid(),
                              "url": dash.view_url if dash else "", "started": started})

    if not quiet:
        print("  AgentGuard-W  |  watch session %s" % sid)
        print("  watching : %s" % describe_targets(targets))
        print("  project  : %s" % project)
        print("  enforce  : %s" % ("ON (kills matching child processes)" if enforce else "OFF (monitor only)"))
        if dash:
            print("  live     : %s" % dash.view_url)
        print("  Ctrl+C to stop watching.")
        print("")

    mon = Monitor(home, sid, project, log, policy, enforce=enforce, scope=scope_roots)
    mon.start(roots)
    try:
        while True:
            time.sleep(0.4)
            if not any(state.pid_alive(p) for p in roots):
                break
    except KeyboardInterrupt:
        log.emit("system", target="watch", decision="info", reason="Watch stopped by user")
    mon.stop()
    elapsed = round(time.time() - t0, 1)

    report = None
    if scan:
        try:
            report = scanner.scan_project(project, snap, sid)
            scanner.write_report(report, sdir)
            s = report["summary"]
            bse = s["by_severity"]
            log.emit("scan", target="report", decision="alert" if s["findings"] else "info",
                     reason="Post-build scan: %d finding(s) (critical %d, high %d, medium %d) in %d file(s)" % (
                         s["findings"], bse.get("critical", 0), bse.get("high", 0),
                         bse.get("medium", 0), s["files_scanned"]))
        except Exception as exc:
            log.emit("system", target="scan", decision="alert", reason="Scan failed: %s" % exc)

    ended = iso_now()
    log.emit("session", target=str(project), decision="info", reason="Watch session ended",
             duration_seconds=elapsed)
    counts = count_decisions(read_session_events(home, sid))
    meta.update({
        "status": "finished", "ended": ended, "exit_code": None,
        "duration_seconds": elapsed, "counts": counts,
        "report": {"findings": report["summary"]["findings"]} if report is not None else None,
    })
    state.write_json(state.session_file(home, sid), meta)
    try:
        from . import trust as trust_mod
        trust_mod.write_trust(home, sid, meta, read_session_events(home, sid), report)
    except Exception:
        pass
    state.clear_active(home, sid)

    if not quiet:
        runner.print_summary(home, sid, None, report, dash.view_url if dash else None)
    if dash is not None:
        dash.stop()
    return {"session": sid, "exit_code": None, "report": report,
            "dashboard_url": dash.view_url if dash else None}
