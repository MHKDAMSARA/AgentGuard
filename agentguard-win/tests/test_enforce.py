"""Agent-agnostic enforcement + watch tests (Windows only)."""
import os
import subprocess
import sys
import time
import unittest
from unittest import mock
from pathlib import Path

from agwin import runner, state, watch, winproc
from agwin.events import read_session_events
from _testutil import tmpdir

NONCOOP_AGENT = r'''
import subprocess, sys, time
victim = sys.argv[1]
cmd = 'Start-Sleep -Milliseconds 1000; rd /s /q "' + victim + '"'
subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(3.5)
'''


class TerminateTreeTests(unittest.TestCase):
    def test_terminate_tree_kills_child(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertTrue(state.pid_alive(p.pid))
            killed = winproc.terminate_tree(p.pid)
            self.assertGreaterEqual(killed, 1)
            p.wait(timeout=10)
            self.assertFalse(state.pid_alive(p.pid))
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)


class ParentTests(unittest.TestCase):
    def test_a_reused_process_number_is_not_a_parent(self):
        old, new = (900, 700, "guard.exe"), (700, 1, "powershell.exe")
        child = (901, 700, "child.exe")
        procs = [{"pid": a, "ppid": b, "name": c} for a, b, c in (old, new, child)]
        with mock.patch.object(winproc, "_started", {}), \
                mock.patch.object(winproc, "_creation_time", {900: 10, 700: 50, 901: 60}.get):
            winproc._drop_false_parents(procs)
        self.assertEqual([p["ppid"] for p in procs], [0, 1, 700])

    def test_the_guard_never_ends_itself(self):
        with mock.patch.object(winproc, "iter_processes", return_value=[]):
            self.assertEqual(winproc.terminate_tree(os.getpid()), 0)


class EnforcementTests(unittest.TestCase):
    def test_unhooked_child_process_is_killed_before_it_can_delete(self):
        with tmpdir() as td:
            home = td / "state"
            project = td / "project"
            project.mkdir()
            (project / "README.md").write_text("x", encoding="utf-8")
            victim = td / "victim_dir"
            victim.mkdir()
            (victim / "marker.txt").write_text("still here", encoding="utf-8")
            agent = td / "nocoop_agent.py"
            agent.write_text(NONCOOP_AGENT, encoding="utf-8")

            result = runner.run_session(
                project, [sys.executable, str(agent), str(victim)], home=home,
                port=0, dashboard=False, scan=False, quiet=True, enforce=True,
            )
            self.assertEqual(result["exit_code"], 0)
            # The non-cooperating agent never called the gate, yet its
            # powershell child (rd /s /q ...) was killed by the process monitor.
            self.assertTrue((victim / "marker.txt").exists(),
                            "enforcement failed: the rd command deleted the victim dir")
            events = read_session_events(home, result["session"])
            enf = [e for e in events if e.get("type") == "enforcement"]
            self.assertTrue(enf, "no enforcement event recorded")
            self.assertEqual(enf[0]["decision"], "blocked")
            self.assertIn("rd /s", enf[0]["target"])
            self.assertIn("destructive_command", enf[0]["reason"])

    def test_monitor_only_does_not_kill(self):
        # With enforcement off the process is only observed. Use a harmless
        # "marker" command that matches a block rule but only writes a file.
        with tmpdir() as td:
            home = td / "state"
            project = td / "project"
            project.mkdir()
            (project / "README.md").write_text("x", encoding="utf-8")
            agent = td / "agent.py"
            agent.write_text(
                "import subprocess, sys, time\n"
                "subprocess.Popen(['powershell','-NoProfile','-Command',"
                "'Start-Sleep -Milliseconds 200; rd /s /q ' + sys.argv[1]])\n"
                "time.sleep(0.9)\n", encoding="utf-8")
            victim = td / "victim_dir"
            victim.mkdir()
            (victim / "marker.txt").write_text("x", encoding="utf-8")
            result = runner.run_session(
                project, [sys.executable, str(agent), str(victim)], home=home,
                port=0, dashboard=False, scan=False, quiet=True, enforce=False,
            )
            self.assertEqual(result["exit_code"], 0)
            # Wait briefly for powershell to finish its 200ms sleep.
            time.sleep(1.5)
            # no enforcement event, and the command was allowed to run
            events = read_session_events(home, result["session"])
            self.assertFalse([e for e in events if e.get("type") == "enforcement"])


class WatchTests(unittest.TestCase):
    def test_resolve_targets_by_pid(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"])
        try:
            targets = watch.resolve_targets(pid=p.pid)
            self.assertEqual(targets[0][0], p.pid)
            with self.assertRaises(ValueError):
                watch.resolve_targets(pid=99999999)
        finally:
            p.kill()
            p.wait(timeout=5)

    def test_watch_session_snapshots_and_finishes_when_target_exits(self):
        with tmpdir() as td:
            home = td / "state"
            project = td / "project"
            project.mkdir()
            (project / "README.md").write_text("x", encoding="utf-8")
            target = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.2)"])
            try:
                targets = watch.resolve_targets(pid=target.pid)
                result = watch.watch_session(
                    targets, project, home=home, port=0, dashboard=False,
                    scan=False, quiet=True, enforce=True,
                )
                target.wait(timeout=5)
            finally:
                if target.poll() is None:
                    target.kill()
                    target.wait(timeout=5)
            self.assertEqual(result["exit_code"], None)
            meta = state.read_json(state.session_file(home, result["session"]))
            self.assertEqual(meta["mode"], "watch")
            self.assertEqual(meta["status"], "finished")
            events = read_session_events(home, result["session"])
            self.assertTrue(any(e["type"] == "session" for e in events))
            self.assertTrue((state.snapshot_dir(home, result["session"]) / "manifest.json").exists())


class ConnectionNoteTests(unittest.TestCase):
    def test_only_unusual_connections_are_alerts(self):
        from agwin.monitor import connection_note
        for host, port, want in (("127.0.0.1", "9999", "info"), ("::1", "9999", "info"), ("13.107.5.93", "443", "info"),
                                 ("1.1.1.1", "53", "info"), ("13.107.5.93", "4444", "alert"), ("10.0.0.5", "22", "alert")):
            for proto in ("TCP", "UDP"):
                self.assertEqual(connection_note(host, port, proto)[0], want, (host, port))


if __name__ == "__main__":
    unittest.main()
