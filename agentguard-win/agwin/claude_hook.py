import json
import os
import sys

MARK = "claude_hook.py"
TOOLS = "Bash|PowerShell|Monitor|Read|Write|Edit|MultiEdit|NotebookEdit|Glob|Grep|WebFetch|mcp__.*"


def _inside(path, folder):
    try:
        return os.path.normcase(os.path.commonpath([path, folder])) == os.path.normcase(folder)
    except ValueError:
        return False


def to_payload(event):
    tool = str(event.get("tool_name") or "")
    args = event.get("tool_input") or {}
    cwd = str(event.get("cwd") or os.getcwd())
    if tool.startswith("mcp__"):
        return None
    if args.get("command"):
        return {"tool": "bash", "command": str(args["command"]), "cwd": cwd}
    if args.get("url"):
        return {"tool": "webfetch", "url": str(args["url"])}
    path = args.get("file_path") or args.get("notebook_path") or args.get("path") or ""
    if tool in ("Glob", "Grep"):
        path = os.path.join(str(path), str(args.get("pattern" if tool == "Glob" else "glob") or ""))
    if not path:
        return None
    path = os.path.abspath(os.path.join(cwd, str(path)))
    claude = os.path.join(os.path.expanduser("~"), ".claude")
    own = [os.environ.get("TEMP") or os.path.join(claude, "tmp"), os.path.join(claude, "projects"), os.path.join(claude, "plans")]
    return {"tool": tool.lower(), "path": path,
            "own_area": any(_inside(path, os.path.abspath(o)) for o in own)}


def revive_guard(home):
    import subprocess
    import time
    app = os.path.join(os.path.dirname(sys.executable), "AgentGuard.exe")
    default = os.path.join(os.path.expanduser("~"), ".agentguard-win")
    if not getattr(sys, "frozen", False) or os.environ.get("AG_HOME") or not os.path.exists(app) \
            or os.path.normcase(os.path.abspath(home)) != os.path.normcase(default):
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            line = str(winreg.QueryValueEx(k, "AgentGuard-W")[0])
        if app.lower() not in line.lower():
            return None
        stamp = os.path.join(home, "restart.stamp")
        if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) > 30:
            os.remove(stamp)
        os.close(os.open(stamp, os.O_CREAT | os.O_EXCL))
        args = [app, "guard", "--quiet", "--include-editors", "--notify"]
        for flags in (0x8 | 0x200 | 0x1000000, 0x8 | 0x200):
            try:
                subprocess.Popen(args, creationflags=flags, close_fds=True, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=home)
                break
            except PermissionError:
                continue
    except OSError:
        pass
    for _ in range(50):
        time.sleep(0.1)
        url = device_gate(home)
        if url and _answers(url):
            return url
    return None


def _answers(url):
    import socket
    host, _, port = url.split("://", 1)[1].rstrip("/").partition(":")
    try:
        socket.create_connection((host, int(port)), timeout=2).close()
        return True
    except OSError:
        return False


def running_gate(home):
    url = device_gate(home)
    return url if url and _answers(url) else revive_guard(home)


def _mcp_calls(event):
    try:
        from . import hooks
    except ImportError:
        import hooks
    return hooks.requests("claude", event)


def device_gate(home):
    def load(*parts):
        try:
            with open(os.path.join(home, *parts), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}
    for sid, item in reversed(list((load("active.json").get("sessions") or {}).items())):
        url = str(item.get("url") or "")
        if url and load("sessions", sid, "session.json").get("mode") == "guard":
            return url.split("/?")[0]
    return None


def ask_gate(url, payload):
    import http.client
    host, _, port = url.split("://", 1)[1].rstrip("/").partition(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    try:
        conn.request("POST", "/api/gate", json.dumps(payload), {"content-type": "application/json"})
        res = conn.getresponse()
        body = json.loads(res.read().decode("utf-8"))
        if res.status != 200 or body.get("decision") not in ("allow", "block", "ask"):
            raise ValueError(body.get("error") or "HTTP %d" % res.status)
        return body
    finally:
        conn.close()


def _ask_user(reason):
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                  "permissionDecisionReason": reason}}
    sys.stdout.buffer.write(json.dumps(out).encode("utf-8"))
    return 0


def main(argv):
    device = argv[0] == "--device"
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        payload = to_payload(event)
        calls = [payload]
        if str(event.get("tool_name") or "").startswith("mcp__"):
            calls = _mcp_calls(event)
        if not calls or calls[0] is None:
            return 0
        url = running_gate(argv[1]) if device else argv[0]
        if url is None:
            return 0
        verdict = None
        for payload in calls:
            if device:
                payload["project"] = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd")
                payload["agent"] = "claude"
            try:
                v = ask_gate(url, payload)
            except OSError as exc:
                if device and not isinstance(exc, TimeoutError):
                    return 0
                raise
            if verdict is None or v["decision"] == "block" or verdict["decision"] == "allow":
                verdict = v
            if v["decision"] == "block":
                break
        if verdict["decision"] == "allow":
            return 0
        if verdict["decision"] == "ask":
            return _ask_user("AgentGuard: %s" % verdict.get("summary", "please confirm"))
        reason = "AgentGuard blocked this action: %s" % verdict.get("summary", "policy")
        if device:
            reason += "\nDo not work around this. Tell the user; they can allow it in the AgentGuard app."
    except Exception as exc:
        if device:
            return _ask_user("AgentGuard could not check this action: %s" % exc)
        reason = "AgentGuard could not check this action, so it was stopped: %s" % exc
    sys.stderr.buffer.write((reason + "\n").encode("utf-8"))
    return 2


def is_claude(command):
    name = os.path.basename(command[0]).lower() if command else ""
    return name in ("claude", "claude.exe", "claude.cmd")


def settings(program, gate_url):
    return {
        "disableAllHooks": False,
        "hooks": {"PreToolUse": [{"matcher": TOOLS, "hooks": [{
            "type": "command", "command": program[0], "args": program[1:] + [gate_url],
            "timeout": 20, "onFailure": "block"}]}]},
    }


def _user_settings_file():
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return os.path.join(base, "settings.json")


def _is_ours(hook):
    words = [str(hook.get("command", ""))] + [str(a) for a in hook.get("args") or []]
    return "--device" in words and any(w.endswith(MARK) or w == "claude-hook" for w in words)


def device_hook_set():
    try:
        with open(_user_settings_file(), encoding="utf-8-sig") as f:
            groups = json.load(f).get("hooks", {}).get("PreToolUse", [])
        return any(_is_ours(h) for g in groups for h in g.get("hooks", []))
    except (OSError, ValueError, AttributeError):
        return False


def set_device_hook(program, home):
    path = _user_settings_file()
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
        data = json.loads(text) if text.strip() else {}
    except FileNotFoundError:
        text, data = None, {}
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise ValueError("%s has an unexpected format; it was not changed" % path)
    before = json.dumps(data)
    groups = []
    for group in data.get("hooks", {}).get("PreToolUse", []):
        left = [h for h in group.get("hooks", []) if not _is_ours(h)]
        if left or not group.get("hooks"):
            groups.append(dict(group, hooks=left))
    if program:
        groups.append({"matcher": TOOLS, "hooks": [{
            "type": "command", "command": program[0],
            "args": program[1:] + ["--device", str(home)], "timeout": 20}]})
    hooks = dict(data.get("hooks", {}), PreToolUse=groups)
    if not groups:
        del hooks["PreToolUse"]
    data["hooks"] = hooks
    if not hooks:
        del data["hooks"]
    if json.dumps(data) == before:
        return None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if text is not None and program:
        with open(path + ".agentguard-backup", "w", encoding="utf-8") as f:
            f.write(text)
    with open(path + ".agentguard-tmp", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(path + ".agentguard-tmp", path)
    return path


def program():
    if getattr(sys, "frozen", False):
        return [os.path.join(os.path.dirname(sys.executable), "ag.exe"), "claude-hook"]
    exe = sys.executable
    if os.path.basename(exe).lower() == "pythonw.exe":
        exe = os.path.join(os.path.dirname(exe), "python.exe")
    return [exe, "-E", "-s", os.path.abspath(__file__)]


def hook_command(command, settings_file):
    clash = [a for a in command[1:] if a.split("=")[0] in ("--settings", "--bare", "--safe-mode")]
    if clash:
        raise ValueError("%s switches off the AgentGuard hook; remove it from the claude command" % clash[0])
    return [command[0], "--settings", str(settings_file)] + list(command[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
