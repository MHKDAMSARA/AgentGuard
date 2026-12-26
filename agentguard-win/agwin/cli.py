"""Command line interface for AgentGuard-W.

    ag run --project DIR -- <agent command ...>
    ag log [-n N] [--session SID]
    ag dashboard [--port N]
    ag scan [--project DIR | --session SID]
    ag undo [SID] --yes
    ag gate --command "rm -rf /"
    ag init [--project DIR] [--opencode]
    ag demo
    ag status
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

from . import scanner, state
from .dashboard import DashboardServer
from .events import count_decisions, read_events, read_session_events
from .policy import PolicyError, load_policy, write_default_policy

PKG_ROOT = Path(__file__).resolve().parent.parent


def _eprint(*args):
    print(*args, file=sys.stderr)


def _parse_run(argv: list[str]):
    if "--" in argv:
        idx = argv.index("--")
        head, command = argv[:idx], argv[idx + 1:]
    else:
        head, command = argv, []
    p = argparse.ArgumentParser(prog="ag run", description="Run an agent under AgentGuard-W")
    p.add_argument("--project", "-p", default=None, help="project folder (default: current directory)")
    p.add_argument("--port", type=int, default=state.DEFAULT_PORT, help="dashboard port (falls back to any free port)")
    p.add_argument("--no-dashboard", action="store_true", help="do not start the local dashboard")
    p.add_argument("--no-scan", action="store_true", help="skip the post-build security scan")
    p.add_argument("--monitor-only", action="store_true",
                   help="do not kill matching child processes (observe/alert only)")
    p.add_argument("--task", default=None,
                   help="what you asked the agent to do (shown in the trust report)")
    p.add_argument("--scope", action="append", default=None,
                   help="extra folder the task is allowed to touch (repeatable; default: the project)")
    p.add_argument("--notify", action="store_true",
                   help="show a Windows toast when an action is blocked / out-of-scope")
    p.add_argument("--quiet", "-q", action="store_true", help="less terminal output")
    args = p.parse_args(head)
    if not command:
        _eprint("error: no agent command. Usage: ag run --project DIR -- <command ...>")
        raise SystemExit(2)
    return args, command


def cmd_run(argv: list[str]) -> int:
    from . import runner

    args, command = _parse_run(argv)
    project = args.project or "."
    home = state.ensure_dirs()
    try:
        result = runner.run_session(
            project, command, home=home, port=args.port,
            dashboard=not args.no_dashboard, scan=not args.no_scan, quiet=args.quiet,
            enforce=not args.monitor_only, task=args.task, scope=args.scope,
            notify=args.notify,
        )
    except ValueError as exc:
        _eprint("error: %s" % exc)
        return 2
    except PolicyError as exc:
        _eprint("error: policy: %s" % exc)
        return 2
    return int(result.get("exit_code") or 0) if result.get("exit_code") is not None else 0


def _fmt_event(ev: dict) -> str:
    ts = str(ev.get("ts", ""))
    t = ts[11:19] if len(ts) >= 19 else ts
    dec = str(ev.get("decision", "info")).upper()
    typ = str(ev.get("type", ""))
    target = str(ev.get("target", "")).replace("\n", " ").replace("\r", " ")
    if len(target) > 92:
        target = target[:89] + "..."
    reason = str(ev.get("reason", "")).replace("\n", " ")
    if len(reason) > 120:
        reason = reason[:117] + "..."
    return "%-8s %-8s %-8s %-92s  %s" % (t, dec, typ, target, reason)


def cmd_log(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag log")
    p.add_argument("--session", "-s", default=None)
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    home = state.ag_home()
    if args.session:
        events = read_session_events(home, args.session)
    else:
        events = read_events(state.global_events_file(home))
    events = events[-max(0, args.n):] if args.n else events
    if args.json:
        print(json.dumps(events, ensure_ascii=False, indent=1))
        return 0
    if not events:
        print("(no events yet - run: ag run --project DIR -- <agent>)")
        return 0
    for ev in events:
        print(_fmt_event(ev))
    return 0


def cmd_dashboard(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag dashboard")
    p.add_argument("--port", type=int, default=state.DEFAULT_PORT)
    p.add_argument("--session", "-s", default=None)
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    sid = args.session or state.latest_session(home)
    if not sid:
        _eprint("no sessions yet - run `ag run ...` or `ag demo` first")
        return 1
    srv = DashboardServer(home, sid, args.port).start()
    print("AgentGuard dashboard: %s" % srv.url)
    print("session: %s   (Ctrl+C to stop)" % sid)
    try:
        while True:
            time.sleep(0.4)
    except KeyboardInterrupt:
        print("")
    finally:
        srv.stop()
    return 0


def cmd_scan(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag scan")
    p.add_argument("--project", "-p", default=None)
    p.add_argument("--session", "-s", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--deep", action="store_true",
                   help="also run pip-audit / npm audit (may need network)")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    report = None
    if args.session:
        meta = state.read_json(state.session_file(home, args.session))
        if not isinstance(meta, dict):
            _eprint("error: unknown session: %s" % args.session)
            return 1
        project = meta.get("project", "")
        snap = state.snapshot_dir(home, args.session)
        report = scanner.scan_project(project, snap, args.session, deep=args.deep)
        scanner.write_report(report, state.session_dir(home, args.session))
    elif args.project:
        report = scanner.scan_project(args.project, None, None, deep=args.deep)
    else:
        report = scanner.scan_project(".", None, None, deep=args.deep)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(scanner.report_markdown(report))
    return 0


def cmd_undo(argv: list[str]) -> int:
    from . import runner

    p = argparse.ArgumentParser(prog="ag undo")
    p.add_argument("session", nargs="?", default=None)
    p.add_argument("--yes", action="store_true")
    p.add_argument("--file", action="append", default=None,
                   help="restore only this project-relative file (repeatable)")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    try:
        res = runner.undo_session(home, args.session, yes=args.yes, files=args.file)
    except ValueError as exc:
        _eprint("error: %s" % exc)
        return 1
    if res.get("needs_confirm"):
        print("This will restore the pre-agent snapshot for: %s" % res["project"])
        if res.get("files"):
            print("Only these files: %s" % ", ".join(res["files"]))
        else:
            print("Current project files added by the agent will be removed.")
        print("Re-run with --yes to confirm:  ag undo %s --yes" % res["session"])
        return 1
    print("Restored snapshot for %s: %d file(s) restored, %d removed" % (
        res["project"], res.get("restored", 0), res.get("removed", 0)))
    if res.get("backup"):
        print("Pre-undo backup saved: %s" % res["backup"])
    return 0


def cmd_init(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag init")
    p.add_argument("--project", "-p", default=None)
    p.add_argument("--global", dest="global_", action="store_true", help="write AG_HOME/policy.json instead of the project")
    p.add_argument("--force", action="store_true")
    p.add_argument("--opencode", action="store_true", help="install the opencode hook plugin into the project")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    project = Path(args.project or ".").expanduser().resolve()
    if args.global_:
        target = home / "policy.json"
    else:
        target = project / ".agentguard" / "policy.json"
        if not project.is_dir():
            _eprint("error: project folder does not exist: %s" % project)
            return 2
    try:
        write_default_policy(target, force=args.force)
    except FileExistsError as exc:
        _eprint("error: %s" % exc)
        return 1
    print("policy written: %s" % target)
    print("Edit allow_hosts to review which network hosts the agent may reach.")
    if args.opencode:
        src = PKG_ROOT / "integrations" / "opencode" / "agentguard.js"
        dst = project / ".opencode" / "plugins" / "agentguard.js"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        print("opencode plugin installed: %s" % dst)
        print("The plugin only enforces while the agent is started through `ag run` (AG_GATE_URL is set).")
    return 0


def cmd_status(argv: list[str]) -> int:
    home = state.ensure_dirs()
    actives = state.list_active(home)
    if actives:
        print("active sessions: %d" % len(actives))
        for active in actives:
            alive = state.pid_alive(int(active.get("pid") or 0))
            print("  %s  %s  %s" % (active.get("session"), active.get("url") or "-",
                                    "RUNNING" if alive else "STALE"))
            if not alive:
                state.clear_active(home, active.get("session"))
    sid = state.latest_session(home)
    if not sid:
        print("no sessions yet")
        return 0
    meta = state.read_json(state.session_file(home, sid)) or {}
    events = read_session_events(home, sid)
    counts = count_decisions(events)
    print("latest session: %s  status=%s  exit=%s" % (sid, meta.get("status"), meta.get("exit_code")))
    print("  project: %s" % meta.get("project"))
    print("  started: %s  ended: %s" % (meta.get("started"), meta.get("ended")))
    print("  blocked=%d alert=%d allowed=%d info=%d" % (
        counts.get("blocked", 0), counts.get("alert", 0), counts.get("allowed", 0), counts.get("info", 0)))
    if meta.get("dashboard_url"):
        print("  dashboard was: %s" % meta.get("dashboard_url"))
    return 0


def cmd_gate(argv: list[str]) -> int:
    from .events import EventLog
    from . import gateway

    p = argparse.ArgumentParser(prog="ag gate")
    p.add_argument("--command", "-c", default=None)
    p.add_argument("--tool", default="bash")
    p.add_argument("--path", default=None)
    p.add_argument("--url", default=None)
    p.add_argument("--session", "-s", default=None)
    p.add_argument("--no-log", action="store_true")
    p.add_argument("text", nargs="*")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    active = state.read_active(home)
    sid = args.session or (active.get("session") if active else None) or state.latest_session(home)
    meta = state.read_json(state.session_file(home, sid)) if sid else None
    project = meta.get("project") if isinstance(meta, dict) else None
    try:
        policy, _src = load_policy(project, home)
    except PolicyError as exc:
        _eprint("error: policy: %s" % exc)
        return 2
    if args.path is not None:
        payload = {"tool": args.tool, "path": args.path}
    elif args.url is not None:
        payload = {"tool": "webfetch", "url": args.url}
    else:
        cmd = args.command if args.command is not None else " ".join(args.text)
        payload = {"tool": "bash", "command": cmd}
    if isinstance(meta, dict) and not args.no_log:
        result = gateway.gate_request(payload, EventLog(home, sid), policy, project)
    else:
        _tool, _target, verdict = gateway.evaluate(payload, policy, project)
        result = {"decision": "allow" if verdict.decision != "block" else "block",
                  "severity": verdict.severity, "summary": verdict.summary,
                  "findings": verdict.findings}
    print(json.dumps(result, ensure_ascii=False))
    return 2 if result.get("decision") == "block" else 0


def cmd_watch(argv: list[str]) -> int:
    from . import watch

    p = argparse.ArgumentParser(prog="ag watch", description="Attach the guard to an already-running process")
    p.add_argument("--pid", type=int, default=None, help="process id to watch (and its children)")
    p.add_argument("--name", default=None, help="image name to watch, e.g. claude, codex, opencode, Code.exe")
    p.add_argument("--auto", action="store_true", help="watch running processes with known AI-agent names")
    p.add_argument("--project", "-p", default=None, help="project folder (default: current directory)")
    p.add_argument("--port", type=int, default=state.DEFAULT_PORT)
    p.add_argument("--no-dashboard", action="store_true")
    p.add_argument("--no-scan", action="store_true")
    p.add_argument("--monitor-only", action="store_true",
                   help="do not kill matching child processes (observe/alert only)")
    p.add_argument("--task", default=None, help="what you asked the agent to do (trust report)")
    p.add_argument("--scope", action="append", default=None,
                   help="extra folder the task is allowed to touch (repeatable; default: the project)")
    p.add_argument("--quiet", "-q", action="store_true")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    try:
        targets = watch.resolve_targets(pid=args.pid, name=args.name, auto=args.auto)
    except ValueError as exc:
        _eprint("error: %s" % exc)
        return 2
    try:
        result = watch.watch_session(
            targets, args.project or ".", home=home, port=args.port,
            dashboard=not args.no_dashboard, scan=not args.no_scan,
            quiet=args.quiet, enforce=not args.monitor_only,
            task=args.task, scope=args.scope,
        )
    except ValueError as exc:
        _eprint("error: %s" % exc)
        return 2
    return 0


def cmd_trust(argv: list[str]) -> int:
    from . import trust as trust_mod

    p = argparse.ArgumentParser(prog="ag trust", description="Plain-language report of what the agent did")
    p.add_argument("--session", "-s", default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    sid = args.session or state.latest_session(home)
    if not sid or not state.session_file(home, sid).exists():
        _eprint("error: no session found")
        return 1
    t, md = trust_mod.load_or_build(home, sid)
    if args.json:
        print(json.dumps(t, ensure_ascii=False, indent=2))
    else:
        print(md)
    return 0


def cmd_guard(argv: list[str]) -> int:
    from . import guard

    p = argparse.ArgumentParser(prog="ag guard", description="Always-on device guard: auto-detect AI agents")
    p.add_argument("--port", type=int, default=state.DEFAULT_PORT)
    p.add_argument("--no-dashboard", action="store_true")
    p.add_argument("--monitor-only", action="store_true", help="do not kill matching child processes")
    p.add_argument("--notify", action="store_true",
                   help="show a Windows toast when an action is blocked / out-of-scope")
    p.add_argument("--no-heuristic", dest="heuristic", action="store_false", default=True,
                   help="disable cmdline-token heuristic detection (node/python-hosted agents)")
    p.add_argument("--include-editors", action="store_true",
                   help="also auto-watch VS Code / Cursor / Windsurf editor processes")
    p.add_argument("--names", default=None, help="extra comma-separated image names to detect (e.g. myagent.exe)")
    p.add_argument("--interval", type=float, default=0.8, help="poll interval seconds (default 0.8)")
    p.add_argument("--duration", type=float, default=None, help="stop after N seconds (for testing)")
    p.add_argument("--quiet", "-q", action="store_true")
    args = p.parse_args(argv)
    extra = [x for x in (args.names or "").split(",") if x.strip()]
    try:
        guard.guard_session(
            home=state.ensure_dirs(), port=args.port, dashboard=not args.no_dashboard,
            enforce=not args.monitor_only, interval=args.interval,
            include_editors=args.include_editors, extra_names=extra,
            quiet=args.quiet, max_seconds=args.duration, notify=args.notify,
            heuristic=args.heuristic, sync_hooks=args.quiet and args.notify,
        )
    except ValueError as exc:
        _eprint("error: %s" % exc)
        return 2
    return 0


def cmd_install(argv: list[str]) -> int:
    from . import guard

    p = argparse.ArgumentParser(prog="ag install")
    p.add_argument("--no-start", action="store_true", help="only add the logon entry, do not start the guard now")
    args = p.parse_args(argv)
    if sys.platform != "win32":
        _eprint("error: ag install is Windows only")
        return 2
    try:
        quoted, guard_args = guard.install_autostart()
    except OSError as exc:
        _eprint("error: could not write the HKCU Run entry: %s" % exc)
        return 1
    print("autostart installed (HKCU Run \\ %s):" % guard.VALUE_NAME)
    print("  " + quoted)
    from . import claude_hook
    try:
        claude_hook.set_device_hook(claude_hook.program(), state.ag_home())
        print("Claude Code hook installed (terminal and VS Code): %s" % claude_hook._user_settings_file())
    except (OSError, ValueError) as exc:
        _eprint("warning: Claude Code hook not installed: %s" % exc)
    from . import hooks, settings
    for agent, result in hooks.sync(settings.load(state.ag_home())["hooks_off"]).items():
        note = hooks.AGENTS[agent].get("note")
        print("%s hook: %s%s" % (hooks.AGENTS[agent]["title"], result, " (%s)" % note if note and result == "on" else ""))
    if not args.no_start:
        guard.stop_running_guard()  # never two guards at once, e.g. after an update
        try:
            pid = guard.start_guard_detached(guard_args)
            print("device guard started in the background (pid %s)" % pid)
        except OSError as exc:
            _eprint("autostart installed, but could not start the guard now: %s" % exc)
            return 1
    print("The guard auto-detects Claude Code, Codex, opencode, ... (add --include-editors for VS Code/Cursor).")
    print("Remove: python ag.py uninstall")
    return 0


def cmd_uninstall(argv: list[str]) -> int:
    from . import guard

    p = argparse.ArgumentParser(prog="ag uninstall")
    p.parse_args(argv)
    removed = guard.uninstall_autostart()  # first: a hook would start the guard again
    stopped = guard.stop_running_guard()
    from . import claude_hook
    try:
        claude_hook.set_device_hook(None, None)
    except (OSError, ValueError) as exc:
        _eprint("warning: Claude Code hook not removed: %s" % exc)
    from . import hooks
    for agent, result in hooks.remove_all().items():
        if result != "off":
            _eprint("warning: %s hook %s" % (agent, result))
    print("running guard stopped: %s" % (("yes (pid %s)" % stopped) if stopped else "no"))
    print("autostart entry removed: %s" % ("yes" if removed else "not present"))
    return 0


def cmd_tray(argv: list[str]) -> int:
    import os
    import subprocess

    from . import tools

    p = argparse.ArgumentParser(prog="ag tray", description="Tray icon helper (pause/resume, dashboard)")
    p.parse_args(argv)
    script = Path(__file__).resolve().parent / "tray.ps1"
    if not script.exists():
        _eprint("error: tray.ps1 not found")
        return 1
    env = os.environ.copy()
    env["AG_HOME"] = str(state.ag_home())
    flags = (getattr(subprocess, "DETACHED_PROCESS", 0)
             | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        subprocess.Popen(
            [tools.system("powershell"), "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass",
             "-File", str(script)],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=flags, close_fds=True,
        )
    except OSError as exc:
        _eprint("error: could not start the tray helper: %s" % exc)
        return 1
    print("AgentGuard tray helper launched (look for the shield icon in the notification area).")
    return 0


def cmd_pause(argv: list[str]) -> int:
    from . import guard

    p = argparse.ArgumentParser(prog="ag pause", description="Pause the always-on guard")
    p.parse_args(argv)
    guard.set_paused(True, state.ag_home())
    print("guard paused (flag: %s). Resume with: ag resume" % guard.pause_file(state.ag_home()))
    return 0


def cmd_resume(argv: list[str]) -> int:
    from . import guard

    p = argparse.ArgumentParser(prog="ag resume", description="Resume the always-on guard")
    p.parse_args(argv)
    guard.set_paused(False, state.ag_home())
    print("guard resumed")
    return 0


def cmd_verify(argv: list[str]) -> int:
    from .events import verify_chain

    p = argparse.ArgumentParser(prog="ag verify", description="Verify the hash chain of the audit log")
    p.add_argument("--session", "-s", default=None)
    args = p.parse_args(argv)
    home = state.ag_home()
    if args.session:
        path = state.session_events_file(home, args.session)
    else:
        active = state.read_active(home)
        sid = (active.get("session") if active else None) or state.latest_session(home)
        path = state.session_events_file(home, sid) if sid else state.global_events_file(home)
    ok, msg = verify_chain(path)
    print(("OK: " if ok else "FAILED: ") + msg + "  (" + str(path) + ")")
    return 0 if ok else 1


def cmd_demo(argv: list[str]) -> int:
    from . import demo

    p = argparse.ArgumentParser(prog="ag demo")
    p.add_argument("--port", type=int, default=state.DEFAULT_PORT)
    p.add_argument("--quiet", "-q", action="store_true")
    p.add_argument("--keep", action="store_true", help="keep the previous demo folder")
    args = p.parse_args(argv)
    return demo.run_demo(port=args.port, quiet=args.quiet, keep=args.keep)


HELP = """AgentGuard-W - whole-device concept guard for local AI agents (Windows MVP)

usage: ag <command> [options]

  run        Run an agent under the guard:   ag run --project DIR -- <agent ...>
  watch      Attach to an existing process:   ag watch --name claude --project DIR
                                             ag watch --pid 1234   |   ag watch --auto
  guard      Always-on auto guard:            ag guard [--include-editors] [--monitor-only]
  install    Autostart + start the guard:     ag install      (remove: ag uninstall)
  pause/resume  Pause or resume the guard:    ag pause   |   ag resume
  tray       Tray icon (pause/resume, dash):  ag tray
  gui        Small desktop window (tkinter):   ag gui
  fileaudit  File-read alerts (admin):      ag fileaudit --watch
  trust      Did the agent do what I asked?  ag trust [--session SID] [--json]
  verify     Check the audit log hash chain: ag verify [--session SID]
  log        Show the audit log:             ag log -n 30   |   ag log --session SID
  dashboard  Serve the live view:            ag dashboard [--port 8787] [--session SID]
  scan       Post-build security scan:       ag scan --project DIR  |  ag scan --session SID
  undo       Restore the pre-agent snapshot: ag undo [SID] --yes
  gate       Ask the policy about one call:  ag gate --command "rm -rf /"
  init       Write policy / opencode hook:   ag init --project DIR [--opencode]
  demo       One-command demo:               ag demo
  status     Active + latest session:        ag status
  version    Show version

State lives in AG_HOME (default ~/.agentguard-win). Set AG_HOME to change it.
"""


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace", line_buffering=True)
        except Exception:
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(HELP)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "claude-hook":  # used by ag.exe; the python version starts the script itself
        from . import claude_hook
        return claude_hook.main(rest)
    if cmd == "agent-hook":
        from . import hooks
        return hooks.main(rest)
    if cmd == "alert":  # started by the guard when it blocked something
        from . import alerts
        return alerts.main(rest)
    handlers = {
        "run": cmd_run, "watch": cmd_watch, "guard": cmd_guard, "install": cmd_install,
        "uninstall": cmd_uninstall, "log": cmd_log, "dashboard": cmd_dashboard,
        "scan": cmd_scan, "undo": cmd_undo, "init": cmd_init, "status": cmd_status,
        "gate": cmd_gate, "demo": cmd_demo, "trust": cmd_trust, "verify": cmd_verify,
        "pause": cmd_pause, "resume": cmd_resume, "tray": cmd_tray, "fileaudit": cmd_fileaudit, "gui": cmd_gui, "app": cmd_app, "isolate": cmd_isolate,
    }
    if cmd in ("version", "--version", "-V"):
        print("AgentGuard-W %s (Windows MVP, Python stdlib only)" % state.VERSION)
        return 0
    fn = handlers.get(cmd)
    if fn is None:
        _eprint("unknown command: %s" % cmd)
        print(HELP)
        return 2
    try:
        return int(fn(rest) or 0)
    except KeyboardInterrupt:
        _eprint("interrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

def cmd_fileaudit(argv: list[str]) -> int:
    import time as _time
    from . import fileaudit
    from .events import EventLog

    p = argparse.ArgumentParser(prog="ag fileaudit",
                                description="File-read alerts from Security log 4663 (run as admin)")
    p.add_argument("--session", "-s", default=None)
    p.add_argument("--minutes", type=int, default=10)
    p.add_argument("--watch", action="store_true")
    p.add_argument("--interval", type=float, default=2.0)
    args = p.parse_args(argv)
    home = state.ensure_dirs()
    active = state.read_active(home)
    sid = args.session or (active.get("session") if active else None) or state.latest_session(home)
    if not sid:
        _eprint("error: no session found. Run an agent with `ag run` first.")
        return 1
    log = EventLog(home, sid)
    seen: set = set()
    added, err = fileaudit.collect_once(log, seen, minutes=args.minutes)
    if err:
        _eprint("error: " + err[:300])
        _eprint("Run this from an ADMIN PowerShell (Security log needs admin).")
        _eprint("Also add a SACL audit entry on the folder (e.g. ~/.ssh) to get 4663 events.")
        return 1
    print("fileaudit: %d event(s) logged to session %s" % (added, sid))
    if not args.watch:
        return 0
    print("watching Security log 4663... Ctrl+C to stop")
    try:
        while True:
            _time.sleep(max(0.5, args.interval))
            n, e = fileaudit.collect_once(log, seen, minutes=1)
            if e:
                _eprint("fileaudit error: " + e[:200])
            elif n:
                print("fileaudit: +%d event(s)" % n)
    except KeyboardInterrupt:
        print("")
    return 0

def cmd_gui(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag gui", description="Small desktop GUI (tkinter)")
    p.parse_args(argv)
    try:
        from . import gui
    except Exception as exc:
        _eprint("error: could not load GUI: %s" % exc)
        return 1
    try:
        return gui.run_gui(state.ensure_dirs())
    except Exception as exc:
        _eprint("error: GUI could not start: %s" % exc)
        return 1

def cmd_app(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="ag app", description="Full dashboard inside a native desktop window")
    p.add_argument("--session", "-s", default=None)
    args = p.parse_args(argv)
    try:
        from . import gui
    except Exception as exc:
        _eprint("error: could not load app: %s" % exc)
        return 1
    try:
        from . import app as app_mod
        return app_mod.run_app(state.ensure_dirs())
    except Exception as exc:
        _eprint("error: could not start the app window: %s" % exc)
        return 1

def cmd_isolate(argv: list[str]) -> int:
    from . import isolate

    if not argv or argv[0] in ("init", "-h", "--help"):
        return isolate.print_status()
    action = argv[0]
    if action == "setup":
        return isolate.setup()
    if action in ("allow", "block"):
        if len(argv) != 3 or argv[1] not in ("--project", "-p"):
            _eprint("usage: ag isolate %s --project DIR" % action)
            return 2
        return isolate.set_access(argv[2], allow=action == "allow")
    if action not in ("run", "agent"):
        _eprint("usage: ag isolate [init|setup|allow|block --project DIR|run --project DIR -- <agent ...>]")
        return 2
    rest = argv[1:]
    project = None
    command: list[str] = []
    if "--" in rest:  # flags after -- belong to the agent
        i = rest.index("--")
        rest, command = rest[:i], rest[i + 1:]
    if "--project" in rest:
        i = rest.index("--project")
        if i + 1 < len(rest):
            project = rest[i + 1]
            rest = rest[:i] + rest[i + 2:]
    elif "-p" in rest:
        i = rest.index("-p")
        if i + 1 < len(rest):
            project = rest[i + 1]
            rest = rest[:i] + rest[i + 2:]
    command = command or rest
    if not project or not command:
        _eprint("usage: ag isolate run --project DIR -- <agent ...>")
        return 2
    if action == "agent":  # internal: started by `isolate run` in the agent's account
        if len(rest) != 3:
            return 2
        return isolate.agent(project, rest[0], rest[1], rest[2], command)
    return isolate.run_agent(project, command)
