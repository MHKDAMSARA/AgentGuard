"""Hash-chain integrity tests for the audit log."""
import json
import unittest
from pathlib import Path

from agwin import state
from agwin.events import EventLog, verify_chain
from _testutil import tmpdir


class HashChainTests(unittest.TestCase):
    def _emit_three(self, home):
        log = EventLog(home, "s1")
        log.emit("command", "echo a", "allowed", "ok")
        log.emit("command", "curl https://evil.example", "blocked", "network_egress")
        log.emit("file", "a.py", "info", "File created")

    def test_chain_verifies(self):
        with tmpdir() as td:
            home = Path(td)
            self._emit_three(home)
            ok, msg = verify_chain(state.session_events_file(home, "s1"))
            self.assertTrue(ok, msg)
            self.assertIn("3 events", msg)
            ok, msg = verify_chain(state.global_events_file(home))
            self.assertTrue(ok, msg)
            self.assertIn("3 events", msg)

    def test_tamper_detected(self):
        with tmpdir() as td:
            home = Path(td)
            self._emit_three(home)
            p = state.session_events_file(home, "s1")
            lines = p.read_text(encoding="utf-8").splitlines()
            ev = json.loads(lines[1])
            ev["reason"] = "ALLOWED - nothing to see here"
            lines[1] = json.dumps(ev, ensure_ascii=False)
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, msg = verify_chain(p)
            self.assertFalse(ok)
            self.assertIn("hash mismatch", msg)

    def test_deleted_line_breaks_chain(self):
        with tmpdir() as td:
            home = Path(td)
            self._emit_three(home)
            p = state.session_events_file(home, "s1")
            lines = p.read_text(encoding="utf-8").splitlines()
            p.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
            ok, msg = verify_chain(p)
            self.assertFalse(ok)

    def test_empty_log_verifies(self):
        with tmpdir() as td:
            p = Path(td) / "empty.jsonl"
            p.write_text("", encoding="utf-8")
            ok, msg = verify_chain(p)
            self.assertTrue(ok)
            self.assertIn("0 events", msg)


if __name__ == "__main__":
    unittest.main()
