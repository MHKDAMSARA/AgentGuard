"""Run one agent session under AgentGuard-W: snapshot -> dashboard -> monitor -> gate -> scan."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import claude_hook, gateway, scanner, snapshot, state
from .dashboard import DashboardServer
from .events import EventLog, count_decisions, iso_now, read_session_events
from .monitor import Monitor
from .policy import PolicyError, load_policy

REFUSE_MSG = "refusing to guard this folder"


def validate_project(project: Path | str) -> Path:
    """Resolve + refuse dangerous / nonsensical project folders."""
    try:
        p = Path(project).expanduser().resolve()
    except OSError as exc:
        raise ValueError("cannot resolve project path: %s" % exc)
    if not p.exists():
        raise ValueError("project folder does not exist: %s" % p)
    if not p.is_dir():
        raise ValueError("project path is not a folder: %s" % p)
    home = Path.home().resolve()
    if p == home or home.is_relative_to(p):
        raise ValueError("%s: home directory (or a parent of it) cannot be the project" % REFUSE_MSG)
    if p == Path(p.anchor):
        raise ValueError("%s: drive root cannot be the project" % REFUSE_MSG)
    try:
        h = state.ag_home()
        if p == h or p.is_relative_to(h) or h.is_relative_to(p):
            raise ValueError("%s: project overlaps AgentGuard's own state folder (%s)" % (REFUSE_MSG, h))
    except OSError:
        pass
    for env_key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_key)
        if base:
            try:
                b = Path(base).resolve()
                if p == b or p.is_relative_to(b):
                    raise ValueError("%s: cannot guard a Windows system folder" % REFUSE_MSG)
            except OSError:
                pass
    return p


def _prepare_command(command: list[str]) -> list[str]:
    if not command:
        return command
    exe = command[0]
    found = shutil.which(exe)
    if found is None:
        return list(command)
    low = found.lower()
    if low.endswith((".cmd", ".bat")):
        comspec = os.environ.get("ComSpec", "cmd.exe")
        return [comspec, "/c", found] + list(command[1:])
    return [found] + list(command[1:])


def _print_banner(sid: str, project: Path, dash_url: str | None, policy_source: str) -> None:
    print("")
    print("  AgentGuard-W  |  session %s" % sid)
    print("  project : %s" % project)
    print("  policy  : %s" % policy_source)
    if dash_url:
        print("  live    : %s" % dash_url)
    print("")


def print_summary(home: Path, sid: str, exit_code: int | None, report: dict | None,
                  dashboard_url: str | None = None) -> None:
    events = read_session_events(home, sid)
    counts = count_decisions(events)
    blocked = [e for e in events if e.get("decision") == "blocked"]
    alerts = [e for e in events if e.get("decision") == "alert"]
    files = sum(1 for e in events if e.get("type") == "file")
    processes = sum(1 for e in events if e.get("type") == "process")
    killed = sum(1 for e in events if e.get("type") == "enforcement" and e.get("decision") == "blocked")
    print("")
    print("  ---- session summary ----")
    print("  exit code : %s" % exit_code)
    print("  blocked   : %d   alerts: %d   allowed: %d   file events: %d   processes: %d   killed: %d" % (
        counts.get("blocked", 0), counts.get("alert", 0), counts.get("allowed", 0),
        files, processes, killed))
    if blocked:
        print("  blocked actions:")
        for ev in blocked[-6:]:
            tgt = ev.get("target", "")
            if len(tgt) > 110:
                tgt = tgt[:107] + "..."
            print("    - %s" % tgt)
    if alerts:
        print("  most recent alerts:")
        for ev in alerts[-4:]:
            tgt = ev.get("target", "")
            if len(tgt) > 110:
                tgt = tgt[:107] + "..."
            print("    - [%s] %s  (%s)" % (ev.get("type"), tgt, ev.get("reason", "")[:90]))
    if report is not None:
        s = report.get("summary", {})
        print("  scan      : %d finding(s) in %d scanned file(s)" % (
            s.get("findings", 0), s.get("files_scanned", 0)))
    print("  report    : %s" % (state.session_dir(home, sid) / "report.md"))
    trust_md = state.session_dir(home, sid) / "trust.md"
    if trust_md.exists():
        print("  trust     : %s" % trust_md)
    print("  audit log : %s" % state.session_events_file(home, sid))
    print("  view again: ag dashboard --session %s" % sid)
    print("  restore   : ag undo %s --yes" % sid)
    print("")


def run_session(project, command, home=None, port: int = state.DEFAULT_PORT,
                dashboard: bool = True, scan: bool = True, quiet: bool = False,
                session_id: str | None = None, enforce: bool = True,
                task: str | None = None, scope: list[str] | None = None,
                notify: bool = False, spawn=None) -> dict:
    """spawn(command, project, sid, gate_url) may start the agent some other way, e.g. as
    another user (see isolate.py). It returns an aslogon.UserProcess, still suspended."""
    home = state.ensure_dirs(home or state.ag_home())
    notifier = on_block = None
    if notify:
        from .alerts import Alerts
        from .notify import toast
        on_block = Alerts(home)
        notifier = lambda title, message: toast(title, message)
    project = validate_project(project)
    if not command:
        raise ValueError("no agent command given (usage: ag run --project DIR -- <command ...>)")
    command = list(command)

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

    sid = session_id or state.new_session_id()
    sdir = state.session_dir(home, sid)
    if sdir.exists():
        raise ValueError("session id already exists: %s" % sid)
    sdir.mkdir(parents=True, exist_ok=True)
    log = EventLog(home, sid, on_block)
    started = iso_now()
    t0 = time.time()
    meta = {
        "id": sid, "status": "running", "project": str(project), "command": command,
        "started": started, "pid": os.getpid(), "policy_source": policy_source,
        "enforce": enforce, "task": task or "", "scope": [str(p) for p in scope_roots],
    }
    state.write_json(state.session_file(home, sid), meta)
    log.emit("session", target=str(project), decision="info", reason="Session started",
             command=" ".join(command)[:200], pid=os.getpid())

    # 1) Snapshot before the agent gets a chance to change anything.
    snap = state.snapshot_dir(home, sid)
    try:
        manifest = snapshot.take_snapshot(project, snap)
        meta["snapshot"] = {"files": len(manifest.get("files", {}))}
        log.emit("snapshot", target="snapshot", decision="info",
                 reason="Pre-agent snapshot saved (%d files)" % len(manifest.get("files", {})))
    except Exception as exc:  # keep going: scan falls back to full-project mode
        meta["snapshot"] = {"error": str(exc)}
        log.emit("system", target="snapshot", decision="alert", reason="Snapshot failed: %s" % exc)

    # 2) Dashboard (optional).
    dash: DashboardServer | None = None
    if dashboard:
        try:
            dash = DashboardServer(home, sid, port, on_block).start()
            meta["dashboard_url"] = dash.view_url
        except Exception as exc:
            log.emit("system", target="dashboard", decision="alert",
                     reason="Dashboard could not start: %s" % exc)
    state.write_json(state.session_file(home, sid), meta)
    state.write_active(home, {"session": sid, "pid": os.getpid(),
                              "url": dash.view_url if dash else "", "started": started})

    env = os.environ.copy()
    env["AG_HOME"] = str(home)
    env["AG_SESSION"] = sid
    env["AG_PROJECT"] = str(project)
    if dash:
        env["AG_GATE_URL"] = dash.url
    else:
        env.pop("AG_GATE_URL", None)
    bin_dir = Path(__file__).resolve().parent.parent / "bin"
    if bin_dir.is_dir():
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")

    if not quiet:
        _print_banner(sid, project, dash.view_url if dash else None, policy_source)

    # 3) Spawn the agent.
    proc: subprocess.Popen | None = None
    spawn_error: str | None = None
    try:
        if spawn is not None:
            proc = spawn(command, project, sid, dash.url if dash else "")
        else:
            argv = list(command)
            if dash and claude_hook.is_claude(argv):
                hook_file = sdir / "claude-hook.json"
                state.write_json(hook_file, claude_hook.settings(claude_hook.program(), dash.url))
                argv = claude_hook.hook_command(argv, hook_file)
            proc = subprocess.Popen(_prepare_command(argv), cwd=str(project), env=env)
    except (OSError, ValueError) as exc:
        spawn_error = str(exc)
        log.emit("system", target="spawn", decision="alert", reason="Could not start agent: %s" % exc)

    monitor: Monitor | None = None
    rc: int | None = None
    if proc is not None:
        meta["agent_pid"] = proc.pid
        state.write_json(state.session_file(home, sid), meta)
        monitor = Monitor(home, sid, project, log, policy, enforce=enforce,
                          scope=scope_roots, notify=notifier)
        if spawn is not None:
            monitor.control(proc)
        monitor.start(proc.pid)
        try:
            if spawn is not None:
                proc.resume()  # only now: nothing runs unwatched
            rc = proc.wait()
        except KeyboardInterrupt:
            log.emit("system", target="agent", decision="alert", reason="Interrupted by user; terminating agent")
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                rc = proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                rc = proc.wait()
            rc = rc if rc is not None else -1
    else:
        rc = -1

    if monitor is not None:
        monitor.stop()
    if proc is not None and spawn is not None:
        proc.close()

    elapsed = round(time.time() - t0, 1)

    # 4) Post-build scan of files changed since the snapshot.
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
    log.emit("session", target=str(project), decision="info", reason="Session ended",
             exit_code=rc, duration_seconds=elapsed)
    counts = count_decisions(read_session_events(home, sid))
    meta.update({
        "status": "finished", "ended": ended, "exit_code": rc,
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
        print_summary(home, sid, rc, report, dash.view_url if dash else None)
    if spawn_error and not quiet:
        print("  ! could not start agent: %s" % spawn_error)
    if dash is not None:
        dash.stop()
    return {"session": sid, "exit_code": rc, "report": report, "home": str(home),
            "dashboard_url": dash.view_url if dash else None, "spawn_error": spawn_error}


def undo_session(home, sid: str | None = None, yes: bool = False,
                 files: list[str] | None = None) -> dict:
    home = Path(home)
    sid = sid or state.latest_session(home)
    if not sid:
        raise ValueError("no session to undo")
    meta = state.read_json(state.session_file(home, sid))
    if not isinstance(meta, dict):
        raise ValueError("unknown session: %s" % sid)
    snap = state.snapshot_dir(home, sid)
    if snapshot.load_manifest(snap) is None:
        raise ValueError("no snapshot for session %s" % sid)
    project = meta.get("project", "")
    if not yes:
        return {"needs_confirm": True, "session": sid, "project": project,
                "snapshot": str(snap), "files": files}
    # safety: keep a copy of the CURRENT project state before we overwrite it
    backup = None
    try:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup_dir = home / "snapshots" / (sid + "-preundo-" + stamp)
        snapshot.take_snapshot(project, backup_dir)
        backup = str(backup_dir)
    except Exception:
        backup = None
    if files:
        res = snapshot.restore_files(project, snap, files)
    else:
        res = snapshot.restore_snapshot(project, snap)
    log = EventLog(home, sid)
    log.emit("undo", target=str(project), decision="info",
             reason="Restored pre-agent snapshot (%d files restored, %d removed)%s" % (
                 res.get("restored", 0), res.get("removed", 0),
                 ("; pre-undo backup: " + backup) if backup else ""))
    return {"needs_confirm": False, "session": sid, "project": project,
            "backup": backup, **res}
