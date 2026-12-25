import unittest
from pathlib import Path
from unittest import mock

import setup_agentguard as setup
from _testutil import tmpdir


class SetupTests(unittest.TestCase):
    def _install(self, td, target):
        payload = Path(td) / "payload"
        (payload / "_internal").mkdir(parents=True, exist_ok=True)
        for n in ("ag.exe", "AgentGuard.exe", "_internal/x.dll"):
            (payload / n).write_text("new")
        with mock.patch.object(setup, "resource", return_value=payload), \
                mock.patch.object(setup, "_shortcut"), mock.patch.object(setup, "_register_uninstall"), \
                mock.patch.object(setup, "_ag") as ag:
            setup.install(target)
        return [c.args[1] for c in ag.call_args_list]

    def test_fresh_install_starts_guard(self):
        with tmpdir() as td:
            t = Path(td) / "app"
            self.assertEqual(self._install(td, t), ["install"])
            self.assertTrue((t / "_internal" / "x.dll").exists())

    def test_update_stops_the_old_guard_first(self):
        with tmpdir() as td:
            t = Path(td) / "app"
            t.mkdir()
            (t / "ag.exe").write_text("old")
            self.assertEqual(self._install(td, t), ["uninstall", "install"])

    def test_refuses_a_folder_with_other_files(self):
        # uninstall deletes the whole folder, so it must be ours alone
        with tmpdir() as td:
            t = Path(td) / "docs"
            t.mkdir()
            (t / "thesis.docx").write_text("x")
            with self.assertRaises(ValueError):
                self._install(td, t)


if __name__ == "__main__":
    unittest.main()
