import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from agwin import cli, isolate
from _testutil import tmpdir


class IsolateTests(unittest.TestCase):
    def _session(self, td, command, **kw):
        """Real job + launcher + monitor, but without switching user."""
        from agwin import aslogon, runner
        self.guard_sid = "S-1-5-32-546"  # stands in for the guard's account

        def spawn(cmd, proj, sid, gate):
            argv = isolate.agent_argv(proj, cmd, sid, gate, self.guard_sid)
            argv[0], argv[1] = sys.executable, str(isolate.HERE / "ag.py")
            self.proc = aslogon.UserProcess("nobody", "x", argv, str(isolate.HERE),
                                            aslogon.LOGON_NETCREDENTIALS_ONLY)
            return self.proc
        project = Path(td) / "project"
        project.mkdir()
        res = runner.run_session(project, command, home=Path(td) / "state", port=0,
                                 quiet=True, scan=False, spawn=spawn, **kw)
        from agwin.events import read_session_events
        return project, res, read_session_events(Path(td) / "state", res["session"])

    def test_agent_runs_under_guard_and_children_are_visible_to_it(self):
        with tmpdir() as td:
            code = ("import os,subprocess;open('gate.txt','w').write(os.environ['AG_GATE_URL']);"
                    "subprocess.run(['ping','-n','3','127.0.0.1'])")
            project, res, events = self._session(td, [sys.executable, "-c", code])
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue((project / "gate.txt").read_text().startswith("http://127.0.0.1:"))
            seen = [e for e in events if e["type"] == "process"]
            self.assertEqual(seen[0]["reason"], "Agent started", seen)
            self.assertTrue(any("ping" in e["target"].lower() for e in seen))

    def test_blocked_child_is_killed_and_agent_survives(self):
        with tmpdir() as td:
            victim = Path(td) / "victim"
            victim.mkdir()
            code = ("import subprocess;subprocess.run(['powershell','-NoProfile','-Command',"
                    "'Start-Sleep 5; rd /s /q %s'])" % str(victim).replace("\\", "/"))
            script = Path(td) / "tool.py"  # not -c: only the child should match a rule
            script.write_text(code, encoding="utf-8")
            _p, res, events = self._session(td, [sys.executable, str(script)])
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(victim.exists())
            self.assertTrue(any(e["type"] == "enforcement" and e["decision"] == "blocked" for e in events))

    def test_leftover_processes_die_with_the_session(self):
        from agwin import state
        with tmpdir() as td:
            code = ("import subprocess;p=subprocess.Popen(['ping','-n','60','127.0.0.1']);"
                    "open('pid.txt','w').write(str(p.pid))")
            project, _res, _e = self._session(td, [sys.executable, "-c", code])
            time.sleep(0.5)
            self.assertFalse(state.pid_alive(int((project / "pid.txt").read_text())))

    def test_new_processes_grant_the_guard_account(self):
        import subprocess
        code = ("import subprocess,sys;sys.path.insert(0,sys.argv[1]);from agwin import aslogon as a;"
                "a.let_guard_see_children('S-1-5-32-546');"
                "import _winapi;p=subprocess.Popen(['ping','-n','4','127.0.0.1'],stdout=-3);"
                "import ctypes as c,ctypes.wintypes as w;adv=c.WinDLL('advapi32');"
                "sd=c.c_void_p();adv.GetSecurityInfo(c.c_void_p(int(p._handle)),6,4,None,None,None,None,c.byref(sd));"
                "t=w.LPWSTR();adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,4,c.byref(t),None);"
                "print(t.value);p.kill()")
        out = subprocess.run([sys.executable, "-c", code, str(isolate.HERE)], capture_output=True, text=True)
        self.assertIn(";;;BG)", out.stdout, out.stderr)

    def test_agent_flags_after_dashes_are_untouched(self):
        with mock.patch.object(isolate, "run_agent", return_value=0) as run:
            cli.main(["isolate", "run", "--project", "D:\\x", "--", "claude", "-p", "hi"])
        run.assert_called_once_with("D:\\x", ["claude", "-p", "hi"])

    def test_copy_tree_skips_and_is_incremental(self):
        with tmpdir() as td:
            src = Path(td) / "src"
            (src / "dist").mkdir(parents=True)
            (src / "dist" / "big.exe").write_text("x")
            (src / "a.py").write_text("1")
            dst = Path(td) / "dst"
            self.assertEqual(isolate.copy_tree(src, dst, isolate.SKIP_TOOL), 1)
            self.assertFalse((dst / "dist").exists())
            self.assertEqual(isolate.copy_tree(src, dst, isolate.SKIP_TOOL), 0)

    def test_session_problem_reports_missing_agent(self):
        with tmpdir() as td:
            self.assertIn("was not found", isolate.session_problem(Path(td), ["no-such-agent-x"]))

    @unittest.skipUnless(isolate.user_exists(), "needs the agagent user")
    def test_block_and_allow_reach_files_without_inheritance(self):
        with tmpdir() as td:
            f = Path(td) / "root" / ".env"
            f.parent.mkdir()
            f.write_text("x")
            isolate._run(["icacls", str(f), "/inheritance:r", "/grant", "*S-1-1-0:F"])
            self.assertEqual(isolate.set_access(f.parent, allow=False), 0)
            self.assertTrue(isolate.acl_denied(f))
            self.assertEqual(f.read_text(), "x")  # our own access is unchanged
            self.assertEqual(isolate.set_access(f.parent, allow=True), 0)
            self.assertFalse(isolate.acl_denied(f))
            self.assertIn("agagent:(M)", isolate._run(["icacls", str(f)]).stdout)

    def test_partial_icacls_failure_is_not_success(self):
        res = mock.Mock(returncode=0, stdout="Successfully processed 1 files", stderr="D:\\x: Access is denied.")
        with mock.patch.object(isolate, "_run", return_value=res):
            self.assertEqual(isolate._icacls_tree(Path("D:/x"), "/deny", "u:R"), 1)


if __name__ == "__main__":
    unittest.main()
