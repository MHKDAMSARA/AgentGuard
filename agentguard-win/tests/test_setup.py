import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import setup_agentguard as setup
from agwin import tools
from _testutil import tmpdir


class SetupTests(unittest.TestCase):
    def _payload(self, td):
        payload = Path(td) / "payload"
        (payload / "_internal").mkdir(parents=True, exist_ok=True)
        for n in ("ag.exe", "AgentGuard.exe", "_internal/x.dll"):
            (payload / n).write_text("new")
        return payload

    def _install(self, td, target):
        payload = self._payload(td)
        with mock.patch.object(setup, "resource", return_value=payload), \
                mock.patch.object(setup, "_shortcut"), mock.patch.object(setup, "_register_uninstall"), \
                mock.patch.object(setup, "_close_window"), mock.patch.object(setup, "_ag") as ag:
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

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_nothing_is_changed_when_the_old_version_keeps_running(self):
        for refused, want in ((True, [("uninstall",), ("install", "--no-start")]), (False, [("uninstall",), ("install",)])):
            with tmpdir() as td:
                t = Path(td) / "app"
                t.mkdir()
                (t / "ag.exe").write_text("old")
                shutil.copy(tools.system("ping"), t / "AgentGuard.exe")  # stands in for the running guard
                before = (t / "AgentGuard.exe").read_bytes()
                running = subprocess.Popen([str(t / "AgentGuard.exe"), "-n", "30", "127.0.0.1"], stdout=subprocess.DEVNULL)
                calls = []

                def ag(_exe, *args):
                    calls.append(args)
                    if refused and args == ("uninstall",):
                        raise RuntimeError("ended")
                wait = setup._in_use
                try:
                    with mock.patch.object(setup, "resource", return_value=self._payload(td)), \
                            mock.patch.object(setup, "_in_use", lambda files: wait(files, 0.5)), \
                            mock.patch.object(setup, "_shortcut") as link, mock.patch.object(setup, "_ag", ag):
                        with self.assertRaisesRegex(RuntimeError, "File Explorer"):
                            setup.install(t)
                    self.assertEqual(calls, want)
                    self.assertFalse(link.called)
                    self.assertEqual((t / "ag.exe").read_text(), "old")
                    self.assertEqual((t / "AgentGuard.exe").read_bytes(), before)
                    self.assertFalse((t / "_internal").exists())
                finally:
                    running.kill()
                    running.wait()

    def test_the_guard_is_started_again_when_copying_fails(self):
        with tmpdir() as td:
            t = Path(td) / "app"
            t.mkdir()
            (t / "ag.exe").write_text("old")
            with mock.patch.object(setup, "resource", return_value=self._payload(td)), \
                    mock.patch.object(setup, "_close_window"), mock.patch.object(setup, "_ag") as ag, \
                    mock.patch.object(setup.shutil, "copytree", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    setup.install(t)
            self.assertEqual([c.args[1] for c in ag.call_args_list], ["uninstall", "install"])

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
