"""Tests for the always-on guard (auto-detection) - Windows only."""
import subprocess
import sys
import unittest
from unittest import mock

from agwin import detect, guard, monitor, state
from agwin.events import EventLog, read_session_events
from agwin.policy import default_policy
from _testutil import tmpdir


class GuardHelperTests(unittest.TestCase):
    def test_target_names(self):
        names = guard.target_names()
        for n in ("claude.exe", "codex.exe", "opencode.exe", "copilot-runtime.exe", "agy.exe"):
            self.assertIn(n, names)
        self.assertNotIn("code.exe", names)
        self.assertIn("code.exe", guard.target_names(include_editors=True))
        extra = guard.target_names(extra=["MyAgent"])
        self.assertIn("myagent.exe", extra)

    def test_find_candidates(self):
        procs = [
            {"pid": 1, "ppid": 0, "name": "explorer.exe"},
            {"pid": 2, "ppid": 1, "name": "claude.exe"},
            {"pid": 3, "ppid": 1, "name": "Codex.exe"},
        ]
        names = {"claude.exe", "codex.exe"}
        hits = guard.find_candidates(procs, names)
        self.assertEqual(sorted(h["pid"] for h in hits), [2, 3])

    def test_agents_inside_node_and_python(self):
        nm = r"C:\Users\A B\AppData\Roaming\npm\node_modules"
        for argv in (["node.exe", nm + r"\@anthropic-ai\claude-code\cli.js", "-p", "x"],
                     [r"C:\n\node.exe", "--no-warnings", nm + r"\@openai\codex\bin\codex.js"],
                     ["node", nm + "/@google/gemini-cli/dist/index.js"],
                     ["python.exe", "-m", "aider"],
                     ["python3.12.exe", r"C:\py\Scripts\aider-script.py"],
                     ["bun.exe", "run", "opencode.ts"]):
            self.assertTrue(detect.hosted_agent(argv), argv)

    def test_other_programs_are_not_agents(self):
        for argv in (["python.exe", "-m", "qa", "hub", "serve", "--model", "qwen2.5:3b"],
                     ["python.exe", "app/server.py", "8790"],
                     ["python.exe", r"C:\Temp\claude\prog.py"],
                     ["python.exe", "-c", "print('claude')"],
                     ["node.exe", r"D:\app\node_modules\vite\bin\vite.js", "--example"],
                     ["node.exe", r"D:\codex\server.js"],
                     ["llama-server.exe", "-m", "qwen.gguf"],
                     ["bash.exe", "-c", "claude"], ["GeminiAppLauncher.exe"], []):
            self.assertFalse(detect.hosted_agent(argv), argv)

    def test_detection_reads_a_real_process(self):
        with tmpdir() as td:
            (td / "aider.py").write_text("import time; time.sleep(5)")
            for args, expected in (([str(td / "aider.py")], True),
                                   (["-c", "import time; time.sleep(5)", "claude"], False)):
                p = subprocess.Popen([sys.executable] + args)
                try:
                    self.assertEqual(guard.heuristic_hit(p.pid), expected)
                finally:
                    p.kill()
                    p.wait(timeout=5)

    def test_build_guard_command(self):
        quoted, args = guard.build_guard_command()
        self.assertIn("ag.py", quoted)
        self.assertIn("guard", args)
        self.assertIn("--quiet", args)


class EditorTreeTests(unittest.TestCase):
    """Nothing is started or ended here: processes are only simulated."""

    def test_own_work_in_editor_is_alerted_but_agent_is_stopped(self):
        cmds = {1: (0, "Code.exe"), 2: (1, "claude.exe"),
                10: (1, r"python server.py --env C:\app\.env"),
                11: (1, r"cmd /c rd /s /q C:\app"),
                20: (2, r"python tool.py C:\app\.env")}
        killed = []
        with tmpdir() as td:
            home = state.ensure_dirs(td / "state")
            mon = monitor.Monitor(home, "s", None, EventLog(home, "s"), default_policy(), enforce=True)
            mon.add_root(1, editor=True)
            mon.add_root(2)
            rows = [{"pid": k, "ppid": v[0], "name": "x.exe"} for k, v in cmds.items()]
            with mock.patch.object(monitor.procs, "iter_processes", return_value=rows), \
                    mock.patch.object(monitor.procs, "get_cmdline", lambda p: cmds[p][1]), \
                    mock.patch.object(monitor.procs, "terminate_tree", lambda p: killed.append(p) or 1):
                mon._proc_poll()
            events = read_session_events(home, "s")
        self.assertEqual(sorted(killed), [11, 20])
        self.assertEqual([e["decision"] for e in events if e.get("detail", {}).get("pid") == 10], ["alert"])


class GuardDetectionTests(unittest.TestCase):
    def test_guard_auto_detects_python_as_agent_with_extra_names(self):
        with tmpdir() as td:
            home = td / "state"
            target = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(4)"])
            try:
                res = guard.guard_session(
                    home=home, port=0, dashboard=False, enforce=True, interval=0.1,
                    extra_names=["python.exe"], quiet=True, max_seconds=1.2,
                )
                pids = [d["pid"] for d in res["agents_detected"]]
                self.assertIn(target.pid, pids)
                events = read_session_events(home, res["session"])
                self.assertTrue(any(e["type"] == "agent" for e in events))
                meta = state.read_json(state.session_file(home, res["session"]))
                self.assertEqual(meta["mode"], "guard")
                self.assertEqual(meta["status"], "finished")
            finally:
                target.kill()
                target.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
