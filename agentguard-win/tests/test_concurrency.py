"""Concurrent active sessions registry (multi-agent support)."""
import os
import unittest
from pathlib import Path

from agwin import state
from _testutil import tmpdir


class ActiveRegistryTests(unittest.TestCase):
    def test_two_active_sessions_kept(self):
        with tmpdir() as td:
            home = Path(td)
            a = {"session": "a", "pid": os.getpid(), "url": "u1", "started": "2026-01-01T00:00:00"}
            b = dict(a, session="b", url="u2", started="2026-01-01T00:01:00")
            state.write_active(home, a)
            state.write_active(home, b)
            self.assertEqual(state.read_active(home)["session"], "b")
            self.assertEqual({x["session"] for x in state.list_active(home)}, {"a", "b"})
            state.clear_active(home, "b")
            self.assertEqual(state.read_active(home)["session"], "a")
            state.clear_active(home, "a")
            self.assertIsNone(state.read_active(home))

    def test_single_session_backward_compatible(self):
        with tmpdir() as td:
            home = Path(td)
            a = {"session": "solo", "pid": os.getpid(), "url": "u", "started": "2026-01-01T00:00:00"}
            state.write_active(home, a)
            self.assertEqual(state.read_active(home)["session"], "solo")
            self.assertEqual(len(state.list_active(home)), 1)


if __name__ == "__main__":
    unittest.main()
