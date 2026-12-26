"""Always-on device guard: auto-detect known AI agents, then watch/enforce.

Nothing to hook, nothing to wrap: `ag guard` polls the process list for known
agent image names (claude.exe, codex.exe, opencode.exe, ...). The moment one
appears it is attached to the same Monitor (process-tree + enforcement) used
by `ag run` / `ag watch`. `ag install` registers the guard at logon (HKCU Run)
and can start it in the background with pythonw.

Honest limits: detection is by image name (add your own with --names), and the
kill enforcement is still the best-effort polling race, not a kernel boundary.
"""
from __future__ import annotations

import faulthandler
import os
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from . import detect, settings, state, procs
from .dashboard import DashboardServer
from .events import EventLog, count_decisions, iso_now, read_session_events
from .monitor import Monitor
from .policy import PolicyError, load_policy

DEFAULT_PORT = state.DEFAULT_PORT

# CLI AI coding agents (image names, lowercase)
AGENT_NAMES = {
    "claude.exe", "claude-code.exe", "codex.exe", "opencode.exe", "opencode-cli.exe",
    "aider.exe", "goose.exe", "gemini.exe", "qwen.exe", "crush.exe", "droid.exe",
    "amp.exe", "copilot.exe", "cursor-agent.exe", "openhands.exe", "cline.exe",
    "roo-code.exe", "kiro.exe",
    "copilot-runtime.exe",  # GitHub Copilot inside VS Code
    "agy.exe",  # Google Antigravity
}
# Editor processes that host AI chats/extensions (opt-in: they spawn many children)
EDITOR_NAMES = {"code.exe", "cursor.exe", "windsurf.exe"}

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "AgentGuard-W"


def pause_file(home=None) -> Path:
    return Path(home or state.ag_home()) / "guard.paused"


def set_paused(paused: bool, home=None) -> Path:
    """Pause/resume the always-on guard (flag file in AG_HOME)."""
    p = pause_file(home)
    if paused:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("paused\n", encoding="utf-8")
    else:
        try:
            p.unlink()
        except OSError:
            pass
    return p


def is_paused(home=None) -> bool:
    return pause_file(home).exists()


def target_names(include_editors: bool = False, extra=None) -> set[str]:
    names = set(AGENT_NAMES)
    if include_editors:
        names |= EDITOR_NAMES
    for n in extra or []:
        n = (n or "").strip().lower()
        if n:
            if not n.endswith(".exe"):
                n += ".exe"
            names.add(n)
    return names


def find_candidates(procs, names) -> list[dict]:
    return [p for p in procs if (p.get("name") or "").lower() in names]


def heuristic_hit(pid: int) -> bool:
    """Catch agents that run inside node.exe / python.exe / bun.exe (see detect.py)."""
    try:
        return detect.hosted_agent(detect.split_cmdline(procs.get_cmdline(pid) or ""))
    except Exception:
        return False


def is_store_process(pid: int) -> bool:
    """Microsoft Store app (e.g. the Claude desktop app) - not a coding agent."""
    try:
        cmd = (procs.get_cmdline(pid) or "").lower()
    except Exception:
        return False
    return "\\windowsapps\\" in cmd


def _update_notice(home, notifier) -> None:
    """Once a day: is there a newer version? One notification per version."""
    told = None
    while notifier:
        if settings.load(home)["update_check"]:
            new = settings.newer_version(home, fetch=True)
            if new and new != told:
                told = new
                notifier("AgentGuard %s is available" % new, "Open AgentGuard to download it.")
        time.sleep(3600)


HOOK_CHECK_SECONDS = 30


def _sync_hooks(home, log, told: dict) -> None:
    """Give agents that were installed since the last check their hook; log only what changed."""
    if os.environ.get("AG_HOME") or autostart_value() != build_guard_command()[0]:
        return  # only the installed guard
    from . import hooks
    for agent, result in hooks.sync(settings.load(home)["hooks_off"]).items():
        if result != told.get(agent) and result != "off":
            log.emit("system", target="%s hook" % agent, reason="Hook " + result,
                     decision="info" if result == "on" else "alert")
        told[agent] = result


def guard_session(home=None, port: int = DEFAULT_PORT, dashboard: bool = True,
                  enforce: bool = True, interval: float = 0.8,
                  include_editors: bool = False, extra_names=None,
                  quiet: bool = False, max_seconds: float | None = None,
                  notify: bool = False, heuristic: bool = True, sync_hooks: bool = False) -> dict:
    home = state.ensure_dirs(home or state.ag_home())
    notifier = on_block = None
    if notify:
        from .alerts import Alerts
        from .notify import toast
        notifier = lambda title, message: settings.load(home)["notify"] and toast(title, message)
        on_block = Alerts(home, lambda: settings.load(home)["notify"])
    try:
        policy, policy_source = load_policy(None, home)
    except PolicyError as exc:
        raise ValueError("policy error: %s" % exc)

    if quiet:  # no console: keep a trace of a hard crash
        try:
            faulthandler.enable(open(home / "guard-crash.log", "a", encoding="utf-8"))
        except (OSError, RuntimeError):
            pass
    names = target_names(include_editors, extra_names)
    sid = state.new_session_id()
    sdir = state.session_dir(home, sid)
    sdir.mkdir(parents=True, exist_ok=True)
    log = EventLog(home, sid, on_block)
    started = iso_now()
    t0 = time.time()
    meta = {
        "id": sid, "status": "running", "mode": "guard", "project": None,
        "command": "(device guard)", "started": started, "pid": os.getpid(),
        "policy_source": policy_source, "enforce": enforce,
        "watch_names": sorted(names),
    }
    state.write_json(state.session_file(home, sid), meta)
    log.emit("session", target="device", decision="info",
             reason="Device guard started - waiting for a known AI agent to start")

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

    if not quiet:
        print("")
        print("  AgentGuard-W  |  device guard session %s" % sid)
        print("  auto-detect : %d agent name(s)%s" % (
            len(names), " + editors" if include_editors else ""))
        print("  enforce     : %s" % ("ON (kills matching child processes)" if enforce else "OFF (monitor only)"))
        if dash:
            print("  live        : %s" % dash.view_url)
        print("  Waiting for an AI agent (claude, codex, opencode, ...) to start. Ctrl+C to stop.")
        print("")

    hooks_told: dict[str, str] = {}
    hooks_next = 0.0
    threading.Thread(target=_update_notice, args=(home, notifier), daemon=True).start()

    mon = Monitor(home, sid, None, log, policy, enforce=enforce, notify=notifier)
    mon.start([])
    last_paused = None
    policy_path = home / "policy.json"

    def policy_stamp():
        try:
            return policy_path.stat().st_mtime_ns
        except OSError:
            return None
    policy_seen = policy_stamp()
    watched: dict[int, str] = {}
    seen: set[tuple] = set()  # (pid, start time): Windows gives old numbers to new processes
    heuristic_seen: set[tuple] = set()
    detected: list[dict] = []
    try:
        while True:
            stamp = policy_stamp()
            if stamp != policy_seen:  # e.g. the Allow button in the app
                policy_seen = stamp
                try:
                    mon.policy = load_policy(None, home)[0]
                    log.emit("system", target="policy", decision="info", reason="Policy reloaded")
                except PolicyError as exc:
                    log.emit("system", target="policy", decision="alert",
                             reason="Policy not reloaded, the previous one stays active: %s" % exc)
            paused_now = is_paused(home)
            if paused_now != last_paused:
                mon.enforce = enforce and not paused_now
                log.emit("system", target="guard", decision="info",
                         reason=("Guard paused" if paused_now else "Guard resumed"))
                if not quiet:
                    print("  [guard] %s" % ("PAUSED (detection/enforcement off)" if paused_now
                                            else "resumed"))
                last_paused = paused_now
            if paused_now:
                time.sleep(max(0.05, float(interval)))
                continue
            if max_seconds is not None and (time.time() - t0) >= max_seconds:
                break
            if sync_hooks and time.monotonic() >= hooks_next:
                hooks_next = time.monotonic() + HOOK_CHECK_SECONDS
                try:
                    _sync_hooks(home, log, hooks_told)
                except Exception as exc:  # hooks are extra: never let them end the guard
                    log.emit("system", target="hooks", decision="alert", reason="Hook check failed: %s" % exc)
            try:
                proc_list = procs.iter_processes()
            except Exception:
                proc_list = []
            keys = {int(p["pid"]): (int(p["pid"]), p.get("started") or 0) for p in proc_list}
            if keys:
                seen &= set(keys.values())
                heuristic_seen &= set(keys.values())
            cand = find_candidates(proc_list, names)
            if heuristic:
                cand_pids = {int(p["pid"]) for p in cand}
                for p in proc_list:
                    pid = int(p["pid"])
                    if pid in cand_pids or keys[pid] in seen or pid == os.getpid():
                        continue
                    if keys[pid] in heuristic_seen:
                        continue
                    heuristic_seen.add(keys[pid])
                    if heuristic_hit(pid):
                        cand.append(p)
            for p in cand:
                pid = int(p["pid"])
                if keys[pid] in seen or pid == os.getpid():
                    continue
                if is_store_process(pid):
                    # e.g. the Claude desktop app is also named claude.exe
                    seen.add(keys[pid])
                    continue
                seen.add(keys[pid])
                nm = p.get("name") or ""
                editor = nm.lower() in EDITOR_NAMES
                helper = editor and watched.get(int(p.get("ppid") or 0), "").lower() == nm.lower()
                watched[pid] = nm
                mon.add_root(pid, editor=editor)
                if helper:
                    continue  # one line per editor, not one per helper process
                detected.append({"pid": pid, "name": nm})
                log.emit("agent", target="%s (pid %d)" % (nm, pid), decision="info",
                         reason="AI agent detected - now watching its process tree",
                         name=nm, pid=pid)
                if not quiet:
                    print("  [guard] AI agent detected: %s (pid %d) -> watching" % (nm, pid))
            for pid in list(watched):
                if not state.pid_alive(pid):
                    mon.remove_root(pid)
                    nm = watched.pop(pid)
                    log.emit("agent_exit", target="%s (pid %d)" % (nm, pid),
                             decision="info", reason="AI agent exited")
                    if not quiet:
                        print("  [guard] AI agent exited: %s (pid %d)" % (nm, pid))
            time.sleep(max(0.05, float(interval)))
    except Exception:
        with open(home / "guard-error.log", "a", encoding="utf-8") as f:
            f.write("%s\n%s\n" % (iso_now(), traceback.format_exc()))
        raise
    except KeyboardInterrupt:
        log.emit("system", target="guard", decision="info", reason="Guard stopped by user")

    mon.stop()
    ended = iso_now()
    log.emit("session", target="device", decision="info", reason="Device guard ended",
             duration_seconds=round(time.time() - t0, 1))
    counts = count_decisions(read_session_events(home, sid))
    meta.update({"status": "finished", "ended": ended, "counts": counts,
                 "agents_detected": detected})
    state.write_json(state.session_file(home, sid), meta)
    state.clear_active(home, sid)

    if not quiet:
        print("")
        print("  guard summary: agents detected %d | blocked %d | alerts %d | allowed %d" % (
            len(detected), counts.get("blocked", 0), counts.get("alert", 0), counts.get("allowed", 0)))
        print("  view again: python ag.py dashboard --session %s" % sid)
    if dash is not None:
        dash.stop()
    return {"session": sid, "agents_detected": detected, "counts": counts}


# ---------------------------------------------------------------------------
# install / uninstall: logon autostart (HKCU\...\Run) + background start
# ---------------------------------------------------------------------------

def build_guard_command() -> tuple[str, list[str]]:
    if getattr(sys, "frozen", False):
        app = Path(sys.executable).with_name("AgentGuard.exe")  # no console window
        exe = str(app if app.exists() else sys.executable)
        quoted = '"%s" guard --quiet --include-editors --notify' % exe
        return quoted, [exe, "guard", "--quiet", "--include-editors", "--notify"]
    interp = Path(sys.executable)
    w = interp.with_name("pythonw.exe")
    if w.exists():
        interp = w
    script = Path(__file__).resolve().parent.parent / "ag.py"
    quoted = '"%s" "%s" guard --quiet --include-editors --notify' % (interp, script)
    args = [str(interp), str(script), "guard", "--quiet", "--include-editors", "--notify"]
    return quoted, args


def autostart_value() -> str | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            val, _t = winreg.QueryValueEx(k, VALUE_NAME)
            return str(val)
    except OSError:
        return None


def install_autostart() -> tuple[str, list[str]]:
    import winreg

    quoted, args = build_guard_command()
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        winreg.SetValueEx(k, VALUE_NAME, 0, winreg.REG_SZ, quoted)
    return quoted, args


def uninstall_autostart() -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, VALUE_NAME)
        return True
    except OSError:
        return False


def start_guard_detached(args: list[str] | None = None) -> int:
    if args is None:
        args = build_guard_command()[1]
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    for extra in (getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0), 0):  # outlive whoever starts us
        try:
            return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=flags | extra, close_fds=True).pid
        except PermissionError:
            if not extra:
                raise
    raise OSError("could not start the guard")


def stop_running_guard() -> int | None:
    """Stop a guard started by `ag install` (only if the pid really is the guard)."""
    home = state.ag_home()
    stopped = None
    for active in state.list_active(home):
        sid = active.get("session")
        meta = state.read_json(state.session_file(home, sid))
        if not isinstance(meta, dict) or meta.get("mode") != "guard":
            continue
        pid = int(meta.get("pid") or 0)
        if pid and state.pid_alive(pid):
            cmd = (procs.get_cmdline(pid) or "").lower()
            if "guard" in cmd and any(x in cmd for x in ("ag.py", "agwin", "ag.exe", "agentguard.exe")):
                procs.terminate_tree(pid)
                deadline = time.time() + 3
                while time.time() < deadline and state.pid_alive(pid):
                    time.sleep(0.1)
                stopped = pid
        state.clear_active(home, sid)
    return stopped
