"""Tests for the always-on guard (auto-detection) - Windows only."""
import subprocess
import sys
import unittest

from agwin import guard, state
from agwin.events import read_session_events
from _testutil import tmpdir


class GuardHelperTests(unittest.TestCase):
    def test_target_names(self):
        names = guard.target_names()
        for n in ("claude.exe", "codex.exe", "opencode.exe"):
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

    def test_heuristic_token_detection(self):
        import subprocess
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)", "claude-code-ish"])
        try:
            self.assertTrue(guard.heuristic_hit(p.pid))
        finally:
            p.kill()
            p.wait(timeout=5)

    def test_build_guard_command(self):
        quoted, args = guard.build_guard_command()
        self.assertIn("ag.py", quoted)
        self.assertIn("guard", args)
        self.assertIn("--quiet", args)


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
