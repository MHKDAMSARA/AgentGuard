"""What the process and network watchers notice. Processes and connections are simulated."""
import contextlib
import ipaddress
import os
import socket
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from agwin import app, events, monitor, netinfo, semgrep_adapter, state, tools, trust
from agwin.events import EventLog, read_session_events, verify_chain
from agwin.monitor import connection_note
from agwin.policy import default_policy
from _testutil import tmpdir

ip = ipaddress.ip_address


class FakeWindows:
    """Processes as {pid: (ppid, started, program, command line)}; tests change the dict."""

    def __init__(self):
        self.procs, self.killed, self.tcp, self.udp, self.time = {}, [], [], [], 1000

    @contextlib.contextmanager
    def monitor(self, enforce=True):
        with tmpdir() as td, contextlib.ExitStack() as stack:
            home = state.ensure_dirs(td / "state")
            mon = monitor.Monitor(home, "s", None, EventLog(home, "s"), default_policy(), enforce=enforce)
            mon._websites = netinfo.AllowedAddresses(lambda h: {ip("140.82.1.1")} if h == "github.com" else set())
            for target, name, new in (
                    (monitor.procs, "iter_processes", self.rows),
                    (monitor.procs, "get_cmdline", lambda p: self.procs[p][3] if p in self.procs else None),
                    (monitor.procs, "image_path", lambda p: self.procs[p][2] if p in self.procs else ""),
                    (monitor.procs, "terminate_tree", lambda p: self.killed.append(p) or 1),
                    (monitor.procs, "now", lambda: self.time),
                    (netinfo, "tcp_connections", lambda: list(self.tcp)),
                    (netinfo, "udp_connections", lambda: list(self.udp)),
                    (netinfo, "dns_servers", lambda: {ip("192.168.1.1")})):
                stack.enter_context(mock.patch.object(target, name, new))
            mon.events = lambda kind="network": [e for e in read_session_events(home, "s") if e["type"] == kind]
            yield mon

    def rows(self):
        self.time += 1
        return [{"pid": k, "ppid": v[0], "started": v[1], "name": os.path.basename(v[2])}
                for k, v in self.procs.items()]


AGENT = r"C:\Users\me\claude.exe"
PYTHON = r"C:\Python314\python.exe"
CMD = r"C:\Windows\System32\cmd.exe"


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.win = FakeWindows()
        self.win.procs = {1: (0, 10, AGENT, "claude")}

    def test_a_background_program_stays_watched_when_its_shell_has_ended(self):
        with self.win.monitor() as mon:
            mon.add_root(1)
            self.win.procs[2] = (1, 20, CMD, "cmd /c start /b python agent_job.py")
            self.win.procs[3] = (2, 21, PYTHON, "python agent_job.py")
            mon._proc_poll()
            del self.win.procs[2]
            mon._proc_poll()
            self.win.procs[3] = (0, 21, PYTHON, "python agent_job.py")  # number of the shell is in use again
            self.win.procs[4] = (3, 30, CMD, r"cmd /c rd /s /q C:\app")
            mon._proc_poll()
            self.assertEqual(self.win.killed, [4])
            del self.win.procs[1]  # and when the agent itself has ended
            mon.remove_root(1)
            self.win.procs[5] = (3, 40, CMD, r"cmd /c rd /s /q C:\app2")
            mon._proc_poll()
            self.assertEqual(self.win.killed, [4, 5])

    def test_shell_that_ended_between_two_looks(self):
        with self.win.monitor() as mon:
            mon.add_root(1)
            self.win.procs[2] = (1, 20, CMD, "cmd /c start.bat")
            mon._proc_poll()
            del self.win.procs[2]
            self.win.procs[3] = (2, 21, CMD, r"cmd /c rd /s /q C:\app")
            mon._proc_poll()
            self.assertEqual(self.win.killed, [3])

    def test_a_stranger_that_used_an_old_number_is_not_the_agents(self):
        with self.win.monitor() as mon:
            mon.add_root(1)
            self.win.procs[2] = (1, 20, CMD, "cmd /c start.bat")
            self.win.procs[3] = (2, 21, PYTHON, "python job.py")
            mon._proc_poll()
            del self.win.procs[2]
            mon._proc_poll()
            self.win.procs[9] = (2, self.win.time + 5, CMD, r"cmd /c rd /s /q C:\app")
            self.win.time += 10
            mon._proc_poll()
            self.assertEqual(self.win.killed, [])
            self.win.procs = {1: (0, 5000, CMD, "cmd"), 7: (1, 5001, CMD, r"cmd /c rd /s /q C:\app")}
            mon._proc_poll()  # the number of the agent itself
            self.assertEqual(self.win.killed, [])
            self.assertEqual(mon._nodes, {})

    def test_a_reused_number_is_checked_again(self):
        with self.win.monitor() as mon:
            mon.add_root(1)
            self.win.procs[2] = (1, 20, CMD, "cmd /c dir")
            mon._proc_poll()
            self.win.procs[2] = (1, 30, CMD, r"cmd /c rd /s /q C:\app")
            mon._proc_poll()
            self.assertEqual(self.win.killed, [2])

    def test_own_work_in_an_editor_stays_only_an_alert(self):
        with self.win.monitor() as mon:
            mon.add_root(1, editor=True)
            self.win.procs[2] = (1, 20, CMD, "cmd /c start.bat")
            self.win.procs[3] = (2, 21, PYTHON, "python server.py")
            mon._proc_poll()
            del self.win.procs[2]
            self.win.procs[4] = (3, 30, PYTHON, r"python server.py --env C:\app\.env")
            mon._proc_poll()
            self.assertEqual(self.win.killed, [])
            self.assertEqual([e["decision"] for e in mon.events("process") if e["detail"]["pid"] == 4], ["alert"])

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_an_editor_may_reset_its_own_data_folder(self):
        code, tool = r"C:\Apps\Code.exe", tools.system("icacls")
        data = os.path.join(os.environ["APPDATA"], "Code")
        cases = [  # (command line, parent, ended?)
            (r"%s %s\agent-host\entries /reset" % (tool, data), 1, False),
            (r"%s %s\agent-host\entries /reset" % (tool, data), 2, True),  # a shell in the editor
            (r"%s %s\agent-host\entries /reset" % (tool, data), 3, True),  # an agent in the editor
            (r"%s %s\agent-host\entries /grant Everyone:F" % (tool, data), 1, True),
            (r"%s %s\..\Other /reset" % (tool, data), 1, True),
            (r"%s %s /reset" % (tool, data + "2"), 1, True),
            (r"%s C:\Users /reset" % tool, 1, True),
            (r"%s %s\a /reset /T" % (tool, data), 1, True)]
        for cmd, parent, ended in cases:
            win = FakeWindows()
            win.procs = {1: (0, 10, code, "Code.exe"), 2: (1, 11, CMD, "cmd"), 3: (1, 12, AGENT, "claude"),
                         4: (parent, 20, tool, cmd)}
            with win.monitor() as mon:
                mon.add_root(1, editor=True)
                mon.add_root(3)
                mon._proc_poll()
                self.assertEqual(win.killed, [4] if ended else [], (cmd, parent))
        win.procs[4] = (1, 30, r"C:\project\icacls.exe", cases[0][0])  # another program of that name
        win.killed.clear()
        with win.monitor() as mon:
            mon.add_root(1, editor=True)
            mon._proc_poll()
            self.assertEqual(win.killed, [4])

    def test_the_guard_itself_is_never_part_of_the_tree(self):
        with self.win.monitor() as mon:
            mon.add_root(1)
            self.win.procs[os.getpid()] = (1, 20, r"C:\AgentGuard.exe", "AgentGuard.exe guard")
            self.win.procs[8] = (os.getpid(), 21, CMD, r"cmd /c rd /s /q C:\app")
            mon._proc_poll()
            self.assertEqual(set(mon._descendants), {1})


class ConnectionTests(unittest.TestCase):
    def test_what_is_ordinary(self):
        dns = {ip("192.168.1.1")}
        cases = [("127.0.0.1", 9999, "TCP", False, "info"), ("::1", 9999, "UDP", False, "info"),
                 ("13.107.5.93", 443, "TCP", True, "info"), ("13.107.5.93", 443, "UDP", True, "info"),
                 ("13.107.5.93", 443, "TCP", False, "alert"), ("13.107.5.93", 80, "UDP", True, "alert"),
                 ("140.82.1.1", 443, "TCP", False, "info"),
                 ("192.168.1.1", 53, "UDP", False, "info"), ("192.168.1.1", 53, "TCP", False, "info"),
                 ("203.0.113.9", 53, "TCP", True, "alert"), ("203.0.113.9", 53, "UDP", False, "alert"),
                 ("13.107.5.93", 4444, "TCP", True, "alert"), ("2001:db8::5", 4444, "TCP", False, "alert"),
                 ("140.82.1.1", 22, "TCP", False, "alert")]
        for host, port, proto, own, want in cases:
            got = connection_note(ip(host), port, proto, own, lambda x: x == ip("140.82.1.1"), dns)[0]
            self.assertEqual(got, want, (host, port, proto, own))

    def _tree(self, win):
        win.procs = {1: (0, 10, AGENT, "claude"), 2: (1, 20, PYTHON, "python build.py"),
                     3: (1, 20, AGENT, "claude --helper")}

    def test_scripts_are_held_to_the_allowed_websites_and_the_agent_is_not(self):
        win = FakeWindows()
        self._tree(win)
        far = ip("198.51.100.7")
        with win.monitor() as mon:
            mon.add_root(1)
            mon._proc_poll()
            win.tcp = [(1, far, 443, "ESTABLISHED"), (3, far, 443, "ESTABLISHED"), (2, far, 443, "ESTABLISHED"),
                       (2, ip("140.82.1.1"), 443, "ESTABLISHED"), (99, far, 4444, "ESTABLISHED")]
            mon._net_poll()
            mon._net_poll()
            self.assertEqual([(e["detail"]["pid"], e["decision"]) for e in mon.events()],
                             [(1, "info"), (3, "info"), (2, "alert"), (2, "info")])
            win.procs[4] = (1, 50, PYTHON, "python build.py")
            win.tcp = [(4, far, 443, "ESTABLISHED"), (4, ip("2001:db8::5"), 4444, "SYN_SENT")]
            mon._proc_poll()
            mon._net_poll()
            self.assertEqual([(e["target"], e["decision"]) for e in mon.events()[4:]],
                             [("198.51.100.7:443", "info"), ("[2001:db8::5]:4444", "alert")])

    def test_an_interpreter_that_hosts_an_agent_does_not_vouch_for_scripts(self):
        win = FakeWindows()
        win.procs = {1: (0, 10, PYTHON, "python -m aider"), 2: (1, 20, PYTHON, "python build.py")}
        with win.monitor() as mon:
            mon.add_root(1)
            mon._proc_poll()
            win.tcp = [(p, ip("198.51.100.7"), 443, "ESTABLISHED") for p in (1, 2)]
            mon._net_poll()
            self.assertEqual([e["decision"] for e in mon.events()], ["info", "alert"])

    def test_a_reused_number_is_logged_again(self):
        win = FakeWindows()
        self._tree(win)
        with win.monitor() as mon:
            mon.add_root(1)
            for started in (20, 60):
                win.procs[2] = (1, started, PYTHON, "python x.py")
                win.tcp = [(2, ip("10.0.0.5"), 22, "ESTABLISHED")]
                win.udp = [(2, ip("10.0.0.5"), 5000)]
                mon._proc_poll()
                mon._net_poll()
            self.assertEqual([e["decision"] for e in mon.events()], ["alert"] * 4)

    def test_unreadable_connections_are_reported_once(self):
        win = FakeWindows()
        self._tree(win)
        with win.monitor() as mon:
            mon.add_root(1)
            mon._proc_poll()
            win.udp = [(2, ip("10.0.0.5"), 5000)]
            with mock.patch.object(netinfo, "tcp_connections", side_effect=OSError("no")):
                mon._net_poll()
                mon._net_poll()
            self.assertEqual([e["target"] for e in mon.events("system")], ["network monitor"])
            self.assertEqual(len(mon.events()), 1)  # the other protocol still works


class NetinfoTests(unittest.TestCase):
    def test_tables(self):
        port = struct.pack(">H", 4444) + b"\0\0"
        row = lambda state, addr, pid: struct.pack("<II4s4s4sI", state, 0, port, socket.inet_aton(addr), port, pid)
        raw = struct.pack("<I", 4) + row(5, "10.0.0.5", 7) + row(2, "0.0.0.0", 7) + row(3, "10.0.0.6", 8) + row(11, "10.0.0.7", 0)
        self.assertEqual(netinfo.parse_tcp4(raw), [(7, ip("10.0.0.5"), 4444, "ESTABLISHED"), (8, ip("10.0.0.6"), 4444, "SYN_SENT")])
        row6 = lambda addr, pid: struct.pack("<16sI4s16sI4sII", b"\0" * 16, 0, port, ip(addr).packed, 0, port, 5, pid)
        raw = struct.pack("<I", 2) + row6("2001:db8::5", 7) + row6("::ffff:127.0.0.1", 8)
        self.assertEqual(netinfo.parse_tcp6(raw), [(7, ip("2001:db8::5"), 4444, "ESTABLISHED"), (8, ip("127.0.0.1"), 4444, "ESTABLISHED")])

    def test_udp_rows(self):
        text = """
Aktive Verbindungen

  Proto  Lokale Adresse         Remoteadresse          Status           PID
  TCP    10.0.0.2:5000          10.0.0.5:443           HERGESTELLT      7
  UDP    0.0.0.0:5353           *:*                                    7
  UDP    10.0.0.2:5000          203.0.113.9:53                         8
  UDP    10.0.0.2:5001          0.0.0.1:53                             8
  UDP    [fe80::1%4]:5000       [2001:db8::5%4]:443                    9
"""
        self.assertEqual(netinfo.parse_udp(text), [(8, ip("203.0.113.9"), 53), (9, ip("2001:db8::5"), 443)])

    def test_allowed_addresses(self):
        asked = []
        table = {"a.example": {ip("192.0.2.1")}, "b.example": {ip("192.0.2.2")}}
        known = netinfo.AllowedAddresses(lambda h: asked.append(h) or table.get(h, set()))
        self.assertTrue(known.contains(ip("192.0.2.1"), ["a.example", "*.c.example"]))
        self.assertFalse(known.contains(ip("192.0.2.9"), ["a.example", "*.c.example"]))
        self.assertEqual(asked, ["a.example"])
        self.assertTrue(known.contains(ip("192.0.2.2"), ["a.example", "b.example"]))  # just allowed
        self.assertFalse(known.contains(ip("192.0.2.2"), ["a.example"]))  # and removed again

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_real_connections(self):
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(family) as server:
                try:
                    server.bind((host, 0))
                except OSError:
                    continue  # IPv6 is switched off here
                server.listen()
                port = server.getsockname()[1]
                with socket.create_connection((host, port)):
                    self.assertIn((os.getpid(), ip(host), port, "ESTABLISHED"), netinfo.tcp_connections())
        self.assertIsInstance(netinfo.udp_connections(), list)
        self.assertIsInstance(netinfo.dns_servers(), set)


class LogTests(unittest.TestCase):
    def test_nothing_is_lost_or_doubled_while_a_log_is_locked(self):
        with tmpdir() as td:
            home = state.ensure_dirs(td / "state")
            log = EventLog(home, "s")
            log.emit("a", target="1")
            real = EventLog._write
            for locked in (log.session_file, log.global_file):
                def write(path, ev):
                    if path == locked:
                        raise PermissionError("locked")
                    return real(path, ev)
                with mock.patch.object(EventLog, "_write", staticmethod(write)):
                    log.emit("a", target="2")
                    log.flush()
            log.flush()
            for path in (log.session_file, log.global_file):
                self.assertEqual([e["target"] for e in events.read_events(path)], ["1", "2", "2"])
                self.assertTrue(verify_chain(path)[0])


class AppStateTests(unittest.TestCase):
    def test_the_window_keeps_old_blocks_and_knows_the_running_agents(self):
        with tmpdir() as td:
            home = state.ensure_dirs(td / "state")
            log = EventLog(home, "s")
            state.write_json(state.session_file(home, "s"), {"id": "s", "status": "running", "pid": os.getpid()})
            for pid, name in ((5, "claude.exe"), (6, "codex.exe")):
                log.emit("agent", target="%s (pid %d)" % (name, pid), name=name, pid=pid)
            log.emit("command", target="old", decision="blocked", reason="BLOCKED - x")
            log.emit("agent_exit", target="codex.exe (pid 6)")
            for i in range(520):
                log.emit("process", target=str(i))
            api = app.Api(home)
            with mock.patch.object(api, "_sid", return_value="s"):
                st = api.get_state()["state"]
                self.assertEqual([e["target"] for e in st["important"]], ["old"])
                self.assertEqual(st["agents"], [{"name": "claude.exe", "pid": 5}])
                self.assertEqual(len(st["events"]), 300)
                self.assertIn("Blocked actions: **1**", api.trust_report())
                log.emit("command", target="new", decision="blocked", reason="BLOCKED - x")
                self.assertIn("Blocked actions: **2**", api.trust_report())  # not an old copy


class TrustTests(unittest.TestCase):
    def test_the_report_says_when_connections_are_left_out(self):
        text = trust.trust_markdown({"network": ["10.0.0.%d:443" % i for i in range(43)]})
        self.assertIn("(+3 more connections", text)
        self.assertNotIn("more connections", trust.trust_markdown({"network": ["10.0.0.1:443"]}))


@unittest.skipUnless(os.name == "nt", "Windows only")
class ToolTests(unittest.TestCase):
    def test_windows_programs_have_a_full_path(self):
        for name in ("netstat", "powershell", "net", "icacls"):
            self.assertTrue(os.path.isabs(tools.system(name)) and os.path.isfile(tools.system(name)), name)

    def test_no_program_is_started_by_its_bare_name(self):
        for path in (Path(tools.__file__).parent).glob("*.py"):
            text = path.read_text(encoding="utf-8-sig")
            for name in ("netstat", "powershell", "npm", "semgrep"):
                self.assertNotIn('["%s"' % name, text, path.name)

    def test_programs_inside_the_project_are_not_used(self):
        with tmpdir() as td:
            project, good = td / "project", td / "good"
            for folder in (project / "bin", good):
                folder.mkdir(parents=True)
                (folder / "semgrep.exe").write_text("x")
            (project / "semgrep.exe").write_text("x")
            path = os.pathsep.join([".", str(project), str(project / "bin"), str(good)])
            with mock.patch.dict(os.environ, {"PATH": path}):
                self.assertEqual(tools.find("semgrep", avoid=project).lower(), str(good / "semgrep.exe").lower())
                with mock.patch.object(semgrep_adapter.subprocess, "run") as run:
                    run.return_value.stdout = "{}"
                    semgrep_adapter.run_semgrep(project)
                self.assertEqual(run.call_args[0][0][0].lower(), str(good / "semgrep.exe").lower())
                self.assertEqual(run.call_args[1]["env"]["NoDefaultCurrentDirectoryInExePath"], "1")
            with mock.patch.dict(os.environ, {"PATH": str(project)}):
                self.assertIsNone(tools.find("semgrep", avoid=project))

    def test_a_planted_netstat_is_not_started(self):
        with tmpdir() as td:
            (td / "netstat.exe").write_bytes(b"not a program")
            env = {k: v for k, v in os.environ.items() if k != "NoDefaultCurrentDirectoryInExePath"}
            code = "from agwin import netinfo; netinfo.udp_connections(); print('ok')"
            r = subprocess.run([sys.executable, "-c", code], cwd=str(td), capture_output=True, text=True,
                               env=dict(env, PYTHONPATH=str(Path(tools.__file__).parent.parent)))
            self.assertEqual(r.stdout.strip(), "ok", r.stderr)


if __name__ == "__main__":
    unittest.main()
