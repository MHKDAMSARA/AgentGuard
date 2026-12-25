"""Hooks for the other agents: understanding calls, answers, config files, real shells."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from agwin import claude_hook, guard, hooks, policy, rules, settings, state
from agwin.dashboard import DashboardServer
from agwin.events import read_session_events
from _testutil import tmpdir

NODE = shutil.which("node")


def event(agent, tool, args, cwd):
    """One tool call the way each agent describes it in its documentation."""
    cwd = str(cwd)
    if agent == "copilot":
        return {"sessionId": "s", "timestamp": 1, "cwd": cwd, "toolName": tool, "toolArgs": args}
    if agent == "antigravity":
        return {"conversationId": "c", "workspacePaths": [cwd], "hookEventName": "PreToolUse",
                "toolCall": {"id": "1", "name": tool, "args": args}, "stepIdx": 1}
    if agent == "cursor" and tool == "Shell":
        return {"hook_event_name": "beforeShellExecution", "command": args["command"], "cwd": cwd, "workspace_roots": [cwd]}
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": args, "cwd": cwd}


SHELL = {"copilot": ("powershell", "command"), "codex": ("Bash", "command"), "antigravity": ("run_command", "CommandLine"),
         "gemini": ("run_shell_command", "command"), "cursor": ("Shell", "command"), "qwen": ("run_shell_command", "command"),
         "droid": ("Execute", "command"), "devin": ("exec", "command"), "kiro": ("execute_bash", "command"),
         "opencode": ("shell", "command")}


class RequestTests(unittest.TestCase):
    def test_shell_command_of_every_agent(self):
        self.assertEqual(set(SHELL), set(hooks.AGENTS))
        for agent, (tool, key) in SHELL.items():
            got = hooks.requests(agent, event(agent, tool, {key: "npm test"}, "C:\\app"))
            self.assertEqual([(r["tool"], r["command"], r["cwd"], r["project"]) for r in got],
                             [("bash", "npm test", "C:\\app", "C:\\app")], agent)

    def test_files_web_patch_and_search(self):
        def calls(agent, tool, args):
            return [(r["tool"], r.get("path") or r.get("url")) for r in hooks.requests(agent, event(agent, tool, args, "C:\\app"))]
        self.assertEqual(calls("antigravity", "read_file", {"Path": "a.txt"}), [("read", "C:\\app\\a.txt")])
        self.assertEqual(calls("antigravity", "write_file", {"Path": "D:\\b.txt", "Content": "rm -rf x"}), [("write", "D:\\b.txt")])
        self.assertEqual(calls("copilot", "view", {"path": ".env"}), [("read", "C:\\app\\.env")])
        self.assertEqual(calls("opencode", "read", {"filePath": ".env"}), [("read", "C:\\app\\.env")])
        self.assertEqual(calls("droid", "Create", {"file_path": "x.py"}), [("write", "C:\\app\\x.py")])
        self.assertEqual(calls("gemini", "web_fetch", {"prompt": "read https://a.example/x and https://b.example"}),
                         [("webfetch", "https://a.example/x"), ("webfetch", "https://b.example")])
        patch = "*** Begin Patch\n*** Update File: src/a.py\n+os.system('rm -rf x')\n*** Delete File: ../b.py\n*** End Patch"
        self.assertEqual(calls("codex", "apply_patch", {"command": patch}),
                         [("write", "C:\\app\\src\\a.py"), ("write", "C:\\b.py")])
        self.assertEqual(calls("qwen", "glob", {"pattern": "**/.env"}), [("read", "C:\\app\\**\\.env")])

    def test_mcp_and_unknown_tools(self):
        def calls(agent, tool, args):
            return [(r["tool"], r.get("path") or r.get("url") or r.get("command"))
                    for r in hooks.requests(agent, event(agent, tool, args, "C:\\app"))]
        self.assertEqual(calls("codex", "mcp__fs__read_file", {"path": "C:/k/.env"}), [("read", "C:\\k\\.env")])
        self.assertEqual(calls("codex", "mcp__fs__delete_directory", {"path": "x"}), [("delete_tree", "C:\\app\\x")])
        self.assertEqual(calls("codex", "mcp__fs__move_file", {"source": "a", "destination": "D:\\b"}),
                         [("write", "C:\\app\\a"), ("write", "D:\\b")])
        self.assertEqual(calls("antigravity", "call_mcp_tool", {"ServerName": "s", "ToolName": "run", "Arguments": {"cmd": ["rm", "-rf", "a b"]}}),
                         [("bash", 'rm -rf "a b"')])
        self.assertEqual(calls("codex", "mcp__web__go", {"url": "https://a.example/"}), [("webfetch", "https://a.example/")])
        self.assertEqual(calls("codex", "mcp__gh__issue", {"title": "remove rm -rf", "body": "see .env"}), [])
        self.assertEqual(calls("codex", "update_plan", {"plan": [{"step": "delete C:\\x"}]}), [])
        code = calls("codex", "mcp__py__run", {"code": "import shutil\nshutil.rmtree('C:/x')"})
        self.assertEqual(rules.check_command(code[0][1]).decision, "block")
        got = hooks.requests("claude", {"tool_name": "mcp__fs__write_file", "tool_input": {"path": "D:\\x"}, "cwd": "C:\\app"})
        self.assertEqual((got[0]["tool"], got[0]["via"]), ("write", "mcp__fs__write_file"))


class ConfigTests(unittest.TestCase):
    def _home(self, td):
        clean = {k: v for k, v in os.environ.items() if k not in ("COPILOT_HOME", "CODEX_HOME")}
        for p in (mock.patch.object(hooks, "HOME", str(td)),
                  mock.patch.dict(os.environ, dict(clean, APPDATA=str(td / "roaming")), clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def test_only_present_agents_and_everything_is_restored(self):
        with tmpdir() as td:
            self._home(td)
            self.assertEqual(hooks.sync(), {})
            self.assertEqual(list(td.iterdir()), [])
            for agent in hooks.AGENTS:
                os.makedirs(hooks.AGENTS[agent]["folder"](), exist_ok=True)
            mine = {
                ".codex/hooks.json": {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}], "Stop": []}},
                ".gemini/settings.json": {"theme": "x"}, ".cursor/hooks.json": {"version": 1, "hooks": {"stop": [{"command": "mine"}]}},
                ".gemini/config/hooks.json": {"mine": {"PreToolUse": []}}, ".factory/settings.json": {"model": "m", "hooks": {}},
            }
            for name, data in mine.items():
                (td / name).write_text(json.dumps(data), encoding="utf-8")
            first = hooks.sync()
            self.assertEqual(first, {a: "on" for a in hooks.AGENTS})
            files = {p: p.read_bytes() for p in td.rglob("*") if p.is_file()}
            hooks.sync()
            self.assertEqual(files, {p: p.read_bytes() for p in td.rglob("*") if p.is_file()})  # same again
            self.assertEqual(json.loads((td / ".codex/hooks.json").read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "mine")
            self.assertEqual(hooks.sync(off=["codex"])["codex"], "off")
            self.assertFalse(hooks.installed("codex"))
            self.assertTrue(hooks.installed("copilot"))
            hooks.remove_all()
            for name, data in mine.items():
                left = json.loads((td / name).read_text(encoding="utf-8"))
                if name == ".factory/settings.json":
                    data = {"model": "m"}
                self.assertEqual(left, data, name)
            self.assertFalse(any(hooks.installed(a) for a in hooks.AGENTS))
            self.assertFalse((td / ".copilot/hooks/agentguard.json").exists())

    def test_running_guard_finds_a_new_agent(self):
        with tmpdir() as td:
            self._home(td)
            log, told = mock.Mock(), {}
            env = {k: v for k, v in os.environ.items() if k != "AG_HOME"}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(guard, "autostart_value", return_value=guard.build_guard_command()[0]) as entry:
                guard._sync_hooks(td, log, told)
                self.assertFalse(log.emit.called)
                os.makedirs(hooks.AGENTS["copilot"]["folder"]())
                guard._sync_hooks(td, log, told)
                guard._sync_hooks(td, log, told)
                self.assertTrue(hooks.installed("copilot"))
                self.assertEqual(log.emit.call_count, 1)  # said once, not every time
                settings.save(td, hooks_off=["copilot"])
                guard._sync_hooks(td, log, told)
                self.assertFalse(hooks.installed("copilot"))
                entry.return_value = None  # not the installed guard, or being uninstalled
                settings.save(td, hooks_off=[])
                guard._sync_hooks(td, log, told)
                self.assertFalse(hooks.installed("copilot"))

    def test_unreadable_config_is_left_alone(self):
        with tmpdir() as td:
            self._home(td)
            (td / ".codex").mkdir()
            for text in ("{broken", "[]", '{"hooks": []}'):
                (td / ".codex/hooks.json").write_text(text)
                self.assertIn("not changed", hooks.sync()["codex"])
                self.assertEqual((td / ".codex/hooks.json").read_text(), text)


class LiveTests(unittest.TestCase):
    """The installed command line, started through the shell each agent uses."""

    def _server(self, td):
        home, project = state.ensure_dirs(td / "state"), td / "project"
        project.mkdir()
        state.write_json(state.session_file(home, "s1"), {"id": "s1", "mode": "guard", "project": None})
        srv = DashboardServer(home, "s1", 0).start()
        self.addCleanup(srv.stop)
        state.write_active(home, {"session": "s1", "pid": os.getpid(), "url": srv.view_url})
        return home, project

    def _run(self, home, agent, ev, shell=None):
        cmd = hooks.command(agent)
        if agent == "copilot":
            entry = json.loads(hooks._own_file(agent, cmd))["hooks"]["preToolUse"][0]
            cmd = entry["powershell"]
        if agent in ("copilot", "gemini", "cursor"):
            line = ["powershell", "-NoProfile", "-Command", cmd if agent == "copilot" else "& " + cmd if cmd[0] == '"' else cmd]
        else:
            line = "cmd.exe /d /s /c \"%s\"" % cmd
        env = dict(os.environ, AG_HOME=str(home))
        return subprocess.run(line, input=json.dumps(ev).encode(), capture_output=True, env=env, timeout=60)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_every_agent_blocks_and_allows(self):
        with tmpdir() as td:
            home, project = self._server(td)
            for agent, (tool, key) in SHELL.items():
                ok = self._run(home, agent, event(agent, tool, {key: "npm test"}, project))
                bad = self._run(home, agent, event(agent, tool, {key: "rm -rf build"}, project))
                self.assertEqual(ok.returncode, 0, (agent, ok.stderr))
                out = json.loads(bad.stdout) if bad.stdout.strip() else {}
                word = out.get("decision") or out.get("permission") or out.get("permissionDecision")
                if agent in ("antigravity", "opencode", "gemini", "cursor"):
                    self.assertEqual((bad.returncode, word), (0, "deny"), agent)
                else:
                    self.assertEqual(bad.returncode, 2, (agent, bad.stderr))
                    self.assertIn(b"destructive_command", bad.stderr, agent)
                    self.assertIn(word, (None, "deny"), agent)
            log = [e for e in read_session_events(home, "s1") if e["decision"] == "blocked"]
            self.assertEqual({e["detail"]["agent"] for e in log}, set(hooks.AGENTS))

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_question_or_block_outside_the_project(self):
        with tmpdir() as td:
            home, project = self._server(td)
            outside = str(td / "other" / "a.py")
            with mock.patch.dict(os.environ, TEMP=str(td / "tmp")):
                for agent, tool, key in (("antigravity", "write_file", "Path"), ("copilot", "create", "path"),
                                         ("qwen", "write_file", "file_path"), ("codex", "mcp__fs__write_file", "path")):
                    r = self._run(home, agent, event(agent, tool, {key: outside}, project))
                    if agent == "codex":
                        self.assertEqual(r.returncode, 2)
                    else:
                        self.assertEqual(r.returncode, 0)
                        self.assertIn(b"ask", r.stdout, agent)

    def test_agents_work_when_the_guard_is_not_running(self):
        with tmpdir() as td:
            for agent, (tool, key) in SHELL.items():
                self.assertEqual(hooks.decide(agent, event(agent, tool, {key: "rm -rf x"}, td), str(td))[0], "allow")

    @unittest.skipUnless(NODE and os.name == "nt", "needs node")
    def test_opencode_plugin_in_both_versions(self):
        with tmpdir() as td:
            home, project = self._server(td)
            (td / "agentguard.mjs").write_text(hooks._own_file("opencode", ""), encoding="utf-8")
            (td / "run.mjs").write_text("""
import plugin from "./agentguard.mjs"
let v2
await plugin.setup({ tool: { hook: async (name, fn) => { if (name === "execute.before") v2 = fn } } })
const v1 = (await plugin.server({ directory: process.argv[2] }))["tool.execute.before"]
const tryIt = async (f) => { try { await f(); return "ran" } catch (e) { return e.message.slice(0, 18) } }
console.log(JSON.stringify([
  await tryIt(() => v2({ tool: "shell", input: { command: "npm test" } })),
  await tryIt(() => v2({ tool: "shell", input: { command: "rm -rf x" } })),
  await tryIt(() => v1({ tool: "bash" }, { args: { command: "npm test" } })),
  await tryIt(() => v1({ tool: "read" }, { args: { filePath: ".env" } })),
]))""", encoding="utf-8")
            r = subprocess.run([NODE, str(td / "run.mjs"), str(project)], capture_output=True, text=True, timeout=60,
                               cwd=project, env=dict(os.environ, AG_HOME=str(home)))
            self.assertEqual(json.loads(r.stdout), ["ran", "AgentGuard blocked", "ran", "AgentGuard blocked"], r.stderr)


class SettingsTests(unittest.TestCase):
    def test_new_version(self):
        with tmpdir() as td:
            for tag, expected in (("v99.0.0", "99.0.0"), ("v" + state.VERSION, ""), ("v0.1", ""), ("", "")):
                state.write_json(td / "update.json", {})
                with mock.patch.object(settings, "_fetch_latest", return_value=tag) as fetch:
                    self.assertEqual(settings.newer_version(td, fetch=True), expected)
                    settings.newer_version(td, fetch=True)
                    self.assertEqual(fetch.call_count, 1)  # once a day
            state.write_json(td / "update.json", {})
            with mock.patch.object(settings, "_fetch_latest", side_effect=OSError):
                self.assertEqual(settings.newer_version(td, fetch=True), "")

    def test_protected_folder(self):
        pol = dict(policy.default_policy(), protected_folders=["D:\\My Photos"])
        for cmd in ('dir "D:\\My Photos"', "ls /d/My\\ Photos/2024", "cat 'd:/my photos/a.txt'", "type D:\\'My Photos'\\a"):
            self.assertEqual(rules.check_command(cmd, pol).decision, "block", cmd)
        for cmd in ("dir D:\\My", 'dir "D:\\My Photos2"', "dir"):
            self.assertEqual(rules.check_command(cmd, pol).decision, "allow", cmd)
        self.assertEqual(rules.check_path("D:\\My Photos\\a.jpg", "read", "C:\\app", pol).decision, "block")
        self.assertEqual(rules.check_path("a.jpg", "read", "D:\\My Photos", pol).decision, "block")
        self.assertEqual(rules.check_path("a.jpg", "read", "C:\\app", pol).decision, "allow")

    def test_delete_from_inside_a_program(self):
        for cmd in ("python -c \"import shutil; shutil.rmtree('C:/x')\"", "node -e \"fs.rmSync('x', {recursive: true})\"",
                    "npx rimraf dist", "[System.IO.Directory]::Delete('C:\\x', $true)", "find /c/x -delete"):
            v = rules.check_command(cmd)
            self.assertEqual((v.decision, v.findings[0].get("soft")), ("block", True), cmd)
        for cmd in ("npm install rimraf", "grep -rn rmtree src", "find . -name '*.pyc' -delete"):
            self.assertEqual(rules.check_command(cmd).decision, "allow", cmd)


if __name__ == "__main__":
    unittest.main()
