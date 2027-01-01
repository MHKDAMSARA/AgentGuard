import unittest
from pathlib import Path

from agwin import snapshot, state
from agwin.events import EventLog, count_decisions, read_events, read_session_events
from _testutil import tmpdir


class SnapshotTests(unittest.TestCase):
    def test_diff_and_restore(self):
        with tmpdir() as td:
            project = Path(td) / "proj"
            snap = Path(td) / "snap"
            project.mkdir()
            (project / "a.txt").write_text("one", encoding="utf-8")
            (project / "b.txt").write_text("two", encoding="utf-8")
            (project / "sub").mkdir()
            (project / "sub" / "c.txt").write_text("three", encoding="utf-8")

            manifest = snapshot.take_snapshot(project, snap)
            self.assertEqual(len(manifest["files"]), 3)

            (project / "a.txt").write_text("CHANGED", encoding="utf-8")
            (project / "b.txt").unlink()
            (project / "new.txt").write_text("agent made me", encoding="utf-8")
            (project / "sub" / "c.txt").write_text("also changed", encoding="utf-8")

            diff = snapshot.diff_from_snapshot(project, snap)
            self.assertEqual(diff["added"], ["new.txt"])
            self.assertEqual(diff["modified"], ["a.txt", "sub/c.txt"])
            self.assertEqual(diff["deleted"], ["b.txt"])

            res = snapshot.restore_snapshot(project, snap)
            self.assertEqual(res["restored"], 3)
            self.assertEqual(res["removed"], 1)
            self.assertEqual((project / "a.txt").read_text(encoding="utf-8"), "one")
            self.assertEqual((project / "b.txt").read_text(encoding="utf-8"), "two")
            self.assertEqual((project / "sub" / "c.txt").read_text(encoding="utf-8"), "three")
            self.assertFalse((project / "new.txt").exists())

    def test_ignored_dirs_not_snapshotted_or_removed(self):
        with tmpdir() as td:
            project = Path(td) / "proj"
            snap = Path(td) / "snap"
            (project / "node_modules").mkdir(parents=True)
            (project / "node_modules" / "pkg.js").write_text("x", encoding="utf-8")
            (project / "keep.txt").write_text("k", encoding="utf-8")
            manifest = snapshot.take_snapshot(project, snap)
            self.assertNotIn("node_modules/pkg.js", manifest["files"])
            (project / "node_modules" / "pkg.js").write_text("changed", encoding="utf-8")
            snapshot.restore_snapshot(project, snap)
            self.assertEqual((project / "node_modules" / "pkg.js").read_text(encoding="utf-8"), "changed")

    def test_missing_manifest(self):
        with tmpdir() as td:
            self.assertIsNone(snapshot.load_manifest(Path(td) / "nope"))
            with self.assertRaises(FileNotFoundError):
                snapshot.restore_snapshot(Path(td), Path(td) / "nope")


class EventLogTests(unittest.TestCase):
    def test_emit_and_read(self):
        with tmpdir() as td:
            home = state.ensure_dirs(Path(td))
            log = EventLog(home, "sess-1")
            ev = log.emit("command", "curl https://evil.example", "blocked", "network_egress: nope",
                          tool="bash", rules=["network_egress"])
            self.assertEqual(ev["decision"], "blocked")
            self.assertEqual(ev["type"], "command")
            self.assertIn("ts", ev)
            log.emit("file", "app.py", "info", "File created")
            events = read_session_events(home, "sess-1")
            self.assertEqual(len(events), 2)
            glob = read_events(state.global_events_file(home))
            self.assertEqual(len(glob), 2)
            counts = count_decisions(events)
            self.assertEqual(counts["blocked"], 1)
            self.assertEqual(counts["total"], 2)

    def test_long_values_are_clipped(self):
        with tmpdir() as td:
            home = Path(td)
            log = EventLog(home, "s")
            ev = log.emit("command", "x" * 5000, "blocked", "y" * 5000)
            self.assertLessEqual(len(ev["target"]), 300)
            self.assertLessEqual(len(ev["reason"]), 500)

    def test_newline_removed_from_target(self):
        with tmpdir() as td:
            log = EventLog(Path(td), "s")
            ev = log.emit("command", "a\nb", "blocked", "x\ny")
            self.assertNotIn("\n", ev["target"])
            self.assertNotIn("\n", ev["reason"])

    def test_sessions_listed(self):
        with tmpdir() as td:
            home = Path(td)
            for sid in ("a", "b"):
                d = state.session_dir(home, sid)
                d.mkdir(parents=True)
                state.write_json(d / "session.json", {"id": sid})
            self.assertEqual(set(state.list_sessions(home)), {"a", "b"})


if __name__ == "__main__":
    unittest.main()
