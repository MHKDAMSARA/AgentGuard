"""Hooks for AI agents other than Claude Code: ask the guard before a tool call runs.

`ag install` (and the guard when it starts) adds a hook to the user settings of every
agent below that is present on this PC. The agent then starts `ag.exe agent-hook <agent>`
before each tool call, with the call as JSON on stdin.

Agents name their tools and arguments differently and rename them now and then, so
requests() goes by meaning and also looks into tools it does not know, MCP tools included.
"""
import json
import os
import re
import subprocess
import sys

try:
    from . import claude_hook
except ImportError:  # started directly as a script
    import claude_hook

HOME = os.path.expanduser("~")
TIMEOUT = 20  # seconds


def _p(*parts):
    return os.path.join(HOME, *parts)


def _env_dir(var, *default):
    return os.environ.get(var) or _p(*default)


# folder: exists when the agent is in use. ask: the agent can show a question to the user.
AGENTS = {
    "copilot": {"title": "GitHub Copilot", "folder": lambda: _env_dir("COPILOT_HOME", ".copilot"),
                "file": "hooks/agentguard.json", "ask": True, "own": [".copilot/session-state"]},
    "codex": {"title": "Codex", "folder": lambda: _env_dir("CODEX_HOME", ".codex"), "file": "hooks.json",
              "own": [".codex/memories"], "note": "Codex runs it after you approve it once with /hooks"},
    "antigravity": {"title": "Google Antigravity", "folder": lambda: _p(".gemini", "config"), "file": "hooks.json",
                    "ask": True, "own": [".gemini/antigravity", ".gemini/antigravity-cli", ".gemini/antigravity-ide"]},
    "gemini": {"title": "Gemini CLI", "folder": lambda: _p(".gemini"), "file": "settings.json",
               "needs_file": True, "own": [".gemini/tmp"]},
    "cursor": {"title": "Cursor", "folder": lambda: _p(".cursor"), "file": "hooks.json",
               "own": [".cursor/plans", ".cursor/projects"]},
    "qwen": {"title": "Qwen Code", "folder": lambda: _p(".qwen"), "file": "settings.json", "ask": True,
             "own": [".qwen/tmp"]},
    "droid": {"title": "Factory Droid", "folder": lambda: _p(".factory"), "file": "settings.json",
              "own": [".factory/specs"]},
    "devin": {"title": "Devin / Windsurf", "file": "config.json", "own": [],
              "folder": lambda: os.path.join(os.environ.get("APPDATA") or _p("AppData", "Roaming"), "devin")},
    "kiro": {"title": "Kiro", "folder": lambda: _p(".kiro"), "file": "hooks/agentguard.json", "own": []},
    "opencode": {"title": "opencode", "folder": lambda: _p(".config", "opencode"),
                 "file": "plugins/agentguard.js", "own": [".local/share/opencode"]},
}

# -- understanding a tool call ---------------------------------------------

_SHELL = {"bash", "powershell", "pwsh", "shell", "exec", "execute", "run_command", "run_shell_command", "exec_command",
          "local_shell", "run_program", "monitor", "execute_bash", "execute_cmd", "run_in_terminal", "terminal"}
_PATCH = {"apply_patch", "patch", "applypatch"}
_READ = {"read", "read_file", "view", "view_file", "readfile", "notebookread", "fs_read", "ls", "list_dir",
         "list_directory", "read_many_files"}
_WRITE = {"write", "write_file", "create", "create_file", "edit", "edit_file", "replace", "str_replace_editor",
          "multiedit", "notebookedit", "notebook_edit", "delete", "delete_file", "fs_write", "write_to_file"}
_SEARCH = {"glob", "grep", "grep_search", "search_file_content", "codebase_search"}
_WEB = {"webfetch", "web_fetch", "fetchurl", "fetch", "fetch_url", "read_url_content"}
_PATH_KEY = re.compile(r"(?:^|_)(?:path|file|filename|filepath|dir|directory|folder|uri|source|destination|src|dst|target)s?$")
_COMMAND_KEYS = {"command", "cmd", "command_line", "commandline", "shell_command"}
_CODE_KEYS = {"code", "script", "javascript", "python", "expression"}
_CHANGES = re.compile(r"write|edit|create|delete|remove|move|rename|update|save|append|patch|upload|replace")
_DELETE_TREE = re.compile(r"(?:delete|remove|rm)_?(?:dir|directory|folder|tree)|rmdir|rmtree")
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>`)]+")


def _snake(key):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key)).lower()


def _first(args, *keys):
    low = {_snake(k): v for k, v in args.items()}
    for k in keys:
        if low.get(k):
            return low[k]
    return ""


def _generic(name, args):
    """Requests for a tool with unknown arguments, such as an MCP tool."""
    out = []
    change = bool(_CHANGES.search(name))
    tree = bool(_DELETE_TREE.search(name)) or (
        bool(re.search(r"delete|remove", name)) and isinstance(args, dict) and args.get("recursive") is True)

    def walk(key, value):
        if len(out) >= 100:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                walk(_snake(k), v)
        elif isinstance(value, list):
            if key in _COMMAND_KEYS and value and all(isinstance(v, str) for v in value):
                out.append({"tool": "bash", "command": subprocess.list2cmdline(value)})
            else:
                for v in value:
                    walk(key, v)
        elif isinstance(value, str) and value.strip():
            if key in _COMMAND_KEYS:
                out.append({"tool": "bash", "command": value})
            elif key in _CODE_KEYS:
                out.append({"tool": "bash", "command": "python - <<'AG_CODE'\n%s\nAG_CODE" % value})
            elif re.match(r"(?i)https?://", value):
                out.append({"tool": "webfetch", "url": value.split()[0]})
            elif _PATH_KEY.search(key) and len(value) < 1000 and "\n" not in value:
                path = re.sub(r"(?i)^file:/+(?=[a-z]:)|^file://", "", value)
                if "://" not in path:
                    out.append({"tool": "delete_tree" if tree else "write" if change else "read", "path": path})

    walk("", args)
    return out


def _calls(name, args):
    name = _snake(name)
    if name in _SHELL:
        command = _first(args, "command", "command_line", "cmd", "program")
        if isinstance(command, list):
            command = subprocess.list2cmdline([str(c) for c in command])
        extra = _first(args, "args")
        if isinstance(extra, list):
            command = "%s %s" % (command, subprocess.list2cmdline([str(c) for c in extra]))
        return [{"tool": "bash", "command": str(command)}] if command else []
    if name in _PATCH:
        text = str(_first(args, "command", "patch_text", "patch", "input"))
        return [{"tool": "write", "path": p.strip()} for p in
                re.findall(r"(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", text)][:200]
    if name in _WEB:
        text = str(_first(args, "url", "urls", "prompt"))
        return [{"tool": "webfetch", "url": u} for u in _URL.findall(text)[:20]]
    if name in _SEARCH:
        # the pattern can name the secret file, e.g. Glob **/.env
        base = str(_first(args, "path", "dir_path"))
        pattern = str(_first(args, "pattern") if name == "glob" else _first(args, "glob", "include"))
        return [{"tool": "read", "path": os.path.join(base, pattern)}] if base or pattern else []
    if name in _READ or name in _WRITE:
        path = _first(args, "file_path", "path", "absolute_path", "notebook_path", "target_file", "dir_path", "filename")
        if isinstance(path, str) and path:
            return [{"tool": "read" if name in _READ else "write", "path": path}]
    return _generic(name, args)


def requests(agent, event):
    """Gate requests for one hook event of any agent."""
    call = event.get("toolCall") or {}
    name = event.get("tool_name") or event.get("toolName") or call.get("name") or ""
    args = event.get("tool_input", event.get("toolArgs", call.get("args")))
    kind = str(event.get("hook_event_name") or event.get("hookEventName") or "")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"command": args}
    if kind == "beforeShellExecution":
        name, args = "shell", {"command": event.get("command")}
    elif kind == "beforeReadFile":
        name, args = "read", {"file_path": event.get("file_path")}
    if not isinstance(args, dict):
        return []
    roots = event.get("workspacePaths") or event.get("workspace_roots") or []
    roots = [str(r) for r in roots if r] or [
        r for r in (os.environ.get("DEVIN_PROJECT_DIR"), os.environ.get("GEMINI_PROJECT_DIR"),
                    os.environ.get("QWEN_PROJECT_DIR"), os.environ.get("FACTORY_PROJECT_DIR")) if r]
    here = str(event.get("cwd") or (roots[0] if roots else os.getcwd()))
    cwd = os.path.normpath(os.path.join(here, str(_first(args, "cwd", "workdir", "working_directory", "dir_path") or "")))
    own = [os.environ.get("TEMP") or _p("AppData", "Local", "Temp")] + [_p(*o.split("/")) for o in AGENTS.get(agent, {}).get("own", ())]
    mcp = kind == "beforeMCPExecution" or re.search(r"(?i)^mcp|^call_mcp_tool$|___", str(name))
    out = _generic(_snake(args.get("ToolName") or name), args) if mcp else _calls(str(name), args)
    for r in out:
        r["agent"] = agent
        if mcp:
            r["via"] = str(name)
        if "path" in r:
            path = os.path.abspath(os.path.join(here, os.path.expanduser(str(r["path"]))))
            r["path"] = path
            r["own_area"] = any(claude_hook._inside(path, os.path.abspath(o)) for o in own)
        elif "command" in r:
            r["cwd"] = cwd
        r["project"] = next((x for x in roots if "path" in r and claude_hook._inside(r["path"], os.path.abspath(x))),
                            roots[0] if roots else here)
    return out


# -- answering the agent ----------------------------------------------------

def can_ask(agent, event):
    if agent == "cursor":
        return event.get("hook_event_name") in ("beforeShellExecution", "beforeMCPExecution")
    return bool(AGENTS[agent].get("ask"))


def answer(agent, decision, reason):
    """(stdout object or None, stderr, exit code) in the words of this agent."""
    deny, ask = decision == "block", decision == "ask"
    word = "deny" if deny else "ask" if ask else "allow"
    code = 2 if deny else 0
    if agent == "antigravity":  # only exit code 0 with JSON counts
        return ({"decision": "deny" if deny else "force_ask", "reason": reason} if deny or ask else {}), "", 0
    if agent == "opencode":  # read by our own plugin
        return {"decision": word, "reason": reason}, "", 0
    if agent == "cursor":
        out = {"permission": word}
        if deny or ask:
            out.update(user_message=reason, agent_message=reason)
        return out, "", 0
    if agent == "gemini":  # started through PowerShell, which turns exit code 2 into 1
        return ({"decision": "deny", "reason": reason} if deny else {}), "", 0
    if agent == "copilot":
        return ({"permissionDecision": word, "permissionDecisionReason": reason} if deny or ask else {}), \
            reason if deny else "", code
    if ask:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                       "permissionDecisionReason": reason}}, "", 0
    return None, reason if deny else "", code


def decide(agent, event, home):
    calls = requests(agent, event)
    url = claude_hook.running_gate(home) if calls else None
    if url is None:
        return "allow", ""  # nothing to check, or the background guard is not running
    ask = can_ask(agent, event)
    worst = ("allow", "")
    for r in calls:
        try:
            v = claude_hook.ask_gate(url, dict(r, can_ask=ask))
        except OSError as exc:
            if isinstance(exc, TimeoutError):
                raise
            return worst  # guard has just stopped
        if v["decision"] == "block":
            return "block", "AgentGuard blocked this action: %s\nDo not work around this. Tell the user; " \
                            "they can allow it in the AgentGuard app." % v.get("summary", "policy")
        if v["decision"] == "ask":
            worst = ("ask", "AgentGuard: %s" % v.get("summary", "please confirm"))
    return worst


def main(argv):
    agent = argv[0] if argv else ""
    if agent not in AGENTS:
        return 0
    event = {}
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
        home = argv[1] if len(argv) > 1 else os.environ.get("AG_HOME") or _p(".agentguard-win")
        decision, reason = decide(agent, event, home)
    except Exception as exc:
        reason = "AgentGuard could not check this action: %s" % exc
        decision = "ask" if can_ask(agent, event if isinstance(event, dict) else {}) else "block"
    out, err, code = answer(agent, decision, reason)
    if out is not None:
        sys.stdout.buffer.write(json.dumps(out).encode("ascii"))
        sys.stdout.buffer.flush()
    if err:
        sys.stderr.buffer.write((err + "\n").encode("utf-8"))
    return code


# -- adding and removing the hooks -------------------------------------------

def _no_spaces(path):
    """The path in a form that needs no quotes: cmd.exe, PowerShell and the agents quote differently."""
    if " " not in path:
        return path
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.kernel32.GetShortPathNameW(path, buf, 1024) and " " not in buf.value:
            return buf.value
    except (AttributeError, OSError):
        pass
    return '"%s"' % path


def command(agent):
    if getattr(sys, "frozen", False):
        words = [os.path.join(os.path.dirname(sys.executable), "ag.exe"), "agent-hook"]
    else:
        words = [claude_hook.program()[0], "-E", "-s", os.path.abspath(__file__)]
    return " ".join([_no_spaces(words[0])] + [_no_spaces(w) for w in words[1:]] + [agent])


def _ours(entry):
    text = json.dumps(entry)
    return "agent-hook" in text or "agwin\\\\\\\\hooks.py" in text or "agwin\\\\hooks.py" in text


def _nested(event, matcher, extra=None, unit=1):
    """Claude Code's layout: event -> groups with a matcher -> commands."""
    def change(data, cmd):
        hooks = data.setdefault("hooks", {})
        groups = [g for g in hooks.get(event, []) if not _ours(g)]
        if cmd:
            handler = {"type": "command", "command": cmd, "timeout": TIMEOUT * unit}
            handler.update({k: cmd for k in extra or []})
            groups.append({"matcher": matcher, "hooks": [handler]})
        hooks[event] = groups
        if not groups:
            del hooks[event]
        if not hooks:
            del data["hooks"]
    return change


def _antigravity(data, cmd):
    data.pop("agentguard", None)
    if cmd:
        data["agentguard"] = {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": cmd, "timeout": TIMEOUT}]}]}


def _cursor(data, cmd):
    hooks = data.setdefault("hooks", {})
    data.setdefault("version", 1)
    for event, matcher in (("beforeShellExecution", None), ("beforeMCPExecution", None), ("beforeReadFile", None),
                           ("preToolUse", "Write|Delete")):
        left = [h for h in hooks.get(event, []) if not _ours(h)]
        if cmd:
            left.append(dict({"command": cmd, "timeout": TIMEOUT}, **({"matcher": matcher} if matcher else {})))
        hooks[event] = left
        if not left:
            del hooks[event]
    if not hooks:
        data.clear()


_CHANGE = {
    "codex": _nested("PreToolUse", "*", ["commandWindows"]), "gemini": _nested("BeforeTool", "*", unit=1000),
    "qwen": _nested("PreToolUse", "*"), "droid": _nested("PreToolUse", "*"), "devin": _nested("PreToolUse", ""),
    "antigravity": _antigravity, "cursor": _cursor,
}

_OPENCODE_PLUGIN = """// Added by AgentGuard. Remove it by switching opencode off in the AgentGuard app.
// Works with opencode 1 (server) and 2 (setup). Asks AgentGuard before every tool call.
import { spawn } from "node:child_process"

const PROGRAM = %s

const check = (tool, args, cwd) => new Promise((resolve) => {
  let out = ""
  const p = spawn(PROGRAM[0], PROGRAM.slice(1), { windowsHide: true })
  const timer = setTimeout(() => { p.kill(); resolve({ decision: "deny", reason: "AgentGuard did not answer" }) }, 20000)
  const done = () => {
    clearTimeout(timer)
    try { resolve(JSON.parse(out)) } catch { resolve({ decision: "allow" }) }
  }
  p.on("error", () => { clearTimeout(timer); resolve({ decision: "allow" }) }) // AgentGuard was removed
  p.stdout.on("data", (d) => { out += d })
  p.on("close", done)
  p.stdin.on("error", () => {})
  p.stdin.end(JSON.stringify({ tool_name: tool, tool_input: args || {}, cwd }))
})

const guard = async (tool, args, cwd) => {
  const v = await check(tool, args, cwd || process.cwd())
  if (v.decision === "deny") throw new Error(v.reason)
}

export default {
  id: "agentguard",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", (event) => guard(event.tool, event.input))
  },
  async server(input) {
    return {
      "tool.execute.before": (call, output) => guard(call.tool, output.args, input && input.directory),
    }
  },
}
"""


def _own_file(agent, cmd):
    """Content for agents that read a whole file of ours."""
    if agent == "copilot":
        exe, rest = (cmd.split(" ", 1) if not cmd.startswith('"') else (cmd[1:].split('"', 1)))
        # When AgentGuard has been deleted by hand, Copilot must keep working.
        ps = "if (Test-Path -LiteralPath '%s') { & '%s' %s; exit $LASTEXITCODE }" % (
            exe.replace("'", "''"), exe.replace("'", "''"), rest.strip())
        return json.dumps({"version": 1, "hooks": {"preToolUse": [
            {"type": "command", "powershell": ps, "timeoutSec": TIMEOUT}]}}, indent=2)
    if agent == "kiro":
        return json.dumps({"version": "v1", "hooks": [
            {"name": "AgentGuard", "trigger": "PreToolUse", "matcher": ".*", "timeout": TIMEOUT,
             "action": {"type": "command", "command": cmd}}]}, indent=2)
    if getattr(sys, "frozen", False):
        words = [os.path.join(os.path.dirname(sys.executable), "ag.exe"), "agent-hook", agent]
    else:
        words = [claude_hook.program()[0], "-E", "-s", os.path.abspath(__file__), agent]
    return _OPENCODE_PLUGIN % json.dumps(words)


def _file(agent):
    return os.path.join(AGENTS[agent]["folder"](), *AGENTS[agent]["file"].split("/"))


def present(agent):
    return os.path.exists(_file(agent)) if AGENTS[agent].get("needs_file") else os.path.isdir(AGENTS[agent]["folder"]())


def installed(agent):
    try:
        with open(_file(agent), encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return False
    return "agent-hook" in text or "hooks.py" in text and "agwin" in text


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".agentguard-tmp", "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(path + ".agentguard-tmp", path)


def set_hook(agent, on):
    """Add or remove the hook; everything else in the file is kept. True when changed."""
    path = _file(agent)
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except FileNotFoundError:
        text = None
    if agent not in _CHANGE:
        new = _own_file(agent, command(agent)) if on else None
        if text == new:
            return False
        if new is None:
            os.remove(path)
        else:
            _write(path, new)
        return True
    data = json.loads(text) if text and text.strip() else {}
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise ValueError("%s has an unexpected format; it was not changed" % path)
    before = json.dumps(data)
    if on or _ours(data):
        _CHANGE[agent](data, command(agent) if on else None)
    if json.dumps(data) == before:
        return False
    if text and on and not os.path.exists(path + ".agentguard-backup"):
        _write(path + ".agentguard-backup", text)
    if not data and not on:
        os.remove(path)  # only our entry was in it
    else:
        _write(path, json.dumps(data, indent=2, ensure_ascii=False))
    return True


def sync(off=()):
    """Bring all agents in line with the settings. Returns {agent: 'on'|'off'|error text}."""
    result = {}
    for agent in AGENTS:
        if not present(agent) and not installed(agent):
            continue
        on = agent not in off and present(agent)
        try:
            set_hook(agent, on)
            result[agent] = "on" if on else "off"
        except (OSError, ValueError) as exc:
            result[agent] = "not changed: %s" % exc
    return result


def remove_all():
    return sync(off=AGENTS)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
