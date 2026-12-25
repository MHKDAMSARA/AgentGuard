"""Tests for undo upgrade + scanner depth (v0.6.0)."""
import unittest
from pathlib import Path

from agwin import runner, scanner, snapshot, state
from _testutil import tmpdir


class UndoUpgradeTests(unittest.TestCase):
    def test_single_file_restore_and_preundo_backup(self):
        with tmpdir() as td:
            home = Path(td) / "state"
            project = Path(td) / "project"
            project.mkdir()
            (project / "a.txt").write_text("one", encoding="utf-8")
            (project / "b.txt").write_text("two", encoding="utf-8")
            state.write_json(state.session_file(home, "s1"), {"id": "s1", "project": str(project)})
            snapshot.take_snapshot(project, state.snapshot_dir(home, "s1"))
            (project / "a.txt").write_text("changed", encoding="utf-8")
            (project / "b.txt").write_text("changed2", encoding="utf-8")
            (project / "new.txt").write_text("new", encoding="utf-8")

            res = runner.undo_session(home, "s1", yes=True, files=["a.txt"])
            self.assertEqual(res["restored"], 1)
            self.assertEqual((project / "a.txt").read_text(encoding="utf-8"), "one")
            self.assertEqual((project / "b.txt").read_text(encoding="utf-8"), "changed2")
            self.assertTrue((project / "new.txt").exists())
            self.assertTrue(res.get("backup") and Path(res["backup"]).exists())
            man = snapshot.load_manifest(res["backup"])
            self.assertIn("new.txt", man["files"])

            res2 = runner.undo_session(home, "s1", yes=True)
            self.assertEqual((project / "b.txt").read_text(encoding="utf-8"), "two")
            self.assertFalse((project / "new.txt").exists())
            self.assertTrue(res2.get("backup"))


class ScannerDepthTests(unittest.TestCase):
    def test_unpinned_requirements(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "requirements.txt").write_text("flask\nrequests==2.31.0\n# comment\n")
            rep = scanner.scan_project(p, None, "s1")
            hits = [f for f in rep["findings"] if f["rule"] == "unpinned_dependency"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["line"], 1)

    def test_package_json_floating_version(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "package.json").write_text('{"dependencies": {"left-pad": "latest"}}')
            rep = scanner.scan_project(p, None, "s1")
            self.assertIn("unpinned_dependency", {f["rule"] for f in rep["findings"]})

    def test_high_entropy_string(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "config.py").write_text('TOKEN = "aB3dE9fG2hI7jK4lM8nO1pQ6rS5tU0vW"\n', encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            self.assertIn("high_entropy_string", {f["rule"] for f in rep["findings"]})

    def test_plain_word_not_entropy_secret(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "config.py").write_text('hello = "this_is_a_long_but_normal_lowercase_name"\n', encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            self.assertNotIn("high_entropy_string", {f["rule"] for f in rep["findings"]})


if __name__ == "__main__":
    unittest.main()
