"""Live monitors (detection / visibility).

* process watcher - follows the agent's process tree and logs new child commands
* file watcher    - logs created / modified / deleted files in the project
* network watcher - logs TCP connections owned by the agent's process tree

Nothing here blocks anything. Enforcement is the Gate (see gateway.py); the
monitor is the "what did the agent actually do" layer and works even for
agents that know nothing about AgentGuard.
"""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path

from . import procs, reviews, rules
from .events import EventLog

IGNORE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".turbo", ".cache", "coverage", ".pytest_cache", ".mypy_cache",
    "target", ".agentguard",
}
MAX_FILES = 25000
EDITOR_KILL_RULES = {"destructive_command", "download_and_execute", "credential_theft_tool"}
HOOK_CMD_RE = re.compile(r'(?i)^"?[^"]*(?:python[\w.]*"? -E -s "?[^"]*\\agwin\\claude_hook\.py|\\ag\.exe"? "?claude-hook)"?'
                         r' (?:http://127\.0\.0\.1:\d+|--device "?[^"]*"?)$')


def scan_tree(root: Path | str) -> dict[str, tuple[int, int]]:
    """Map relative path -> (mtime_ns, size) for a project tree."""
    root = Path(root)
    out: dict[str, tuple[int, int]] = {}
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in IGNORE_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                if p.is_symlink():
                    continue
                st = p.stat()
            except OSError:
                continue
            rel = str(p.relative_to(root)).replace("\\", "/")
            out[rel] = (st.st_mtime_ns, st.st_size)
            if len(out) >= MAX_FILES:
                return out
    return out


def file_kind(rel: str) -> str:
    """'alert' when the file name looks like a secret store."""
    try:
        if rules.SENSITIVE_PATH_RE.search("\\" + rel.replace("/", "\\")):
            return "alert"
        return "info"
    except Exception:
        return "info"


ORDINARY_PORTS = {"53", "80", "443"}  # DNS and web: every agent uses these all the time


def connection_note(host: str, port: str, proto: str) -> tuple:
    """(decision, reason) for one observed connection. Nothing is blocked here."""
    if host == "::1" or host.startswith("127."):
        return "info", "Loopback %s connection observed" % proto
    if port in ORDINARY_PORTS:
        return "info", "Ordinary web or DNS connection observed (%s)" % proto
    return "alert", "External %s connection on an unusual port (detection only)" % proto


class Monitor:
    def __init__(self, home, session, project, log: EventLog, policy: dict,
                 enforce: bool = False, scope=None, notify=None):
        self.home = Path(home)
        self.session = session
        self.project = Path(project) if project else None
        self.log = log
        self.policy = policy
        self.enforce = enforce
        self.notify = notify  # optional callable(title, message) for desktop toasts
        # directories the task is allowed to touch (default: the project itself)
        self.scope = list(scope) if scope else None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._roots: set[int] = set()
        self._descendants: set[int] = set()
        self._known: set[int] = set()
        self._file_state: dict[str, tuple[int, int]] | None = None
        self._seen_net: set[tuple] = set()
        # enforcement mode polls faster so a matching shell is killed sooner
        self._proc_interval = 0.12 if enforce else 0.35
        self._file_interval = 0.7
        self._net_interval = 1.2
        self.started = False
        self._job = None  # aslogon.UserProcess when the agent runs as another user
        self._agent_seen = False
        self._editors: set[int] = set()
        self._user_allowed: set[int] = set()  # shells running a command you allowed

    def control(self, job) -> None:
        """Follow and enforce through a job the guard owns, not only the parent chain."""
        self._job = job

    # -- lifecycle ---------------------------------------------------------
    def start(self, agent_pid) -> None:
        """agent_pid may be one pid or a collection of root pids."""
        if isinstance(agent_pid, (list, tuple, set)):
            self._roots = {int(x) for x in agent_pid}
        else:
            self._roots = {int(agent_pid)}
        self._known = set(self._roots)  # the roots themselves are not "children"
        self._file_state = scan_tree(self.project) if self.project is not None else None
        self._threads = [
            threading.Thread(target=self._proc_loop, name="ag-proc", daemon=True),
            threading.Thread(target=self._net_loop, name="ag-net", daemon=True),
        ]
        if self.project is not None:
            self._threads.append(
                threading.Thread(target=self._file_loop, name="ag-file", daemon=True))
        for t in self._threads:
            t.start()
        self.started = True

    def add_root(self, pid: int, editor: bool = False) -> None:
        """Watch one more root process (used by the auto guard).

        editor: a code editor. What runs below it may be the user's own work, so only
        EDITOR_KILL_RULES end a process there; other matches become alerts.
        """
        pid = int(pid)
        with self._lock:
            if editor:
                self._editors.add(pid)
            self._roots.add(pid)
            self._known.add(pid)

    def remove_root(self, pid: int) -> None:
        with self._lock:
            self._roots.discard(int(pid))
            self._editors.discard(int(pid))

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=3.0)
        try:
            self._file_poll()
        except Exception:
            pass
        self.started = False

    # -- process tree ------------------------------------------------------
    def _reviewed(self, pid: int, cmd: str, by_pid: dict, stop: set[int]) -> bool:
        """The gate or the user has already decided about this process."""
        rest, _by_user = reviews.match_shell(cmd)
        if rest is not None and rules.check_command(rest, self.policy).decision != "block":
            return True
        if reviews.user_allowed_program(cmd):
            return True
        # everything below a shell that runs a command the user allowed
        ids = {x["id"] for x in self.policy.get("allow_exact", [])}
        seen = {pid}
        pid = by_pid.get(pid, {}).get("ppid")
        while pid in by_pid and pid not in stop and pid not in seen:
            seen.add(pid)
            cmd = procs.get_cmdline(pid) or ""
            if pid in self._user_allowed or reviews.match_shell(cmd)[1] or rules.action_id(cmd) in ids:
                self._user_allowed.add(pid)
                return True
            pid = by_pid[pid].get("ppid")
        return False

    def _proc_loop(self) -> None:
        if not procs.IS_WINDOWS:
            return
        while not self._stop.is_set():
            try:
                self._proc_poll()
            except Exception:
                pass
            self._stop.wait(self._proc_interval)

    def _proc_poll(self) -> None:
        with self._lock:
            roots = set(self._roots)
            editors = set(self._editors)
        if not roots:
            return
        proc_list = procs.iter_processes()
        by_pid = {p["pid"]: p for p in proc_list}
        children: dict[int, list[int]] = {}
        for p in proc_list:
            children.setdefault(p["ppid"], []).append(p["pid"])

        def tree(start: set[int]) -> set[int]:
            found, stack = set(start), list(start)
            while stack:
                for c in children.get(stack.pop(), []):
                    if c not in found:
                        found.add(c)
                        stack.append(c)
            return found

        desc = tree(roots)
        agent_tree = tree(roots - editors) if editors else set(desc)
        if self._job is not None:
            desc |= self._job.pids()
        with self._lock:
            self._descendants = set(desc)

        new = desc - self._known
        # direct children first, so the agent is recognised before what it starts
        for pid in sorted(new, key=lambda x: (by_pid.get(x, {}).get("ppid") not in roots, x)):
            p = by_pid.get(pid)
            if not p:
                continue
            name = p.get("name") or ""
            self._known.add(pid)
            if name.lower() == "conhost.exe":
                continue
            cmd = procs.get_cmdline(pid)
            if self._job is not None:
                # The launcher's first child is the agent itself, which you typed.
                if not self._agent_seen and p.get("ppid") in roots:
                    self._agent_seen = True
                    self.log.emit("process", target=cmd or name, decision="info",
                                  reason="Agent started", pid=pid, ppid=p.get("ppid"), name=name)
                    continue
                if not cmd and pid in self._job.pids():
                    self.log.emit("process", target=name, decision="alert", pid=pid, name=name,
                                  reason="Command line is hidden from the guard; rules could not be checked")
            cmd = cmd or name
            try:
                v = rules.apply_allowed(cmd, rules.check_process(cmd, self.policy), self.policy)
            except Exception:
                v = rules.Verdict("allow", [], "rule check failed")
            if not v.findings and (HOOK_CMD_RE.search(cmd) or len(cmd) < 600 and " agent-hook " in cmd):
                continue  # our own hook, once per tool call; the gate logs the call itself

            # Scope alert: the command mentions paths outside the declared scope.
            # This is an ALERT only (never a reason to kill by itself).
            if self.scope and self.project is not None:
                try:
                    from . import scope as scope_mod
                    extra = scope_mod.scope_findings(cmd, self.project, self.scope, self.home)
                except Exception:
                    extra = []
                if extra:
                    self.log.emit("scope", target=cmd, decision="alert",
                                  reason=extra[0]["message"], pid=pid,
                                  ppid=p.get("ppid"), name=name, cmd=cmd[:1000])
                    if self.notify:
                        try:
                            self.notify("AgentGuard: out-of-scope access", extra[0]["message"])
                        except Exception:
                            pass
                    v = rules._verdict(list(v.findings) + extra)

            # Agent-agnostic enforcement: kill a matching child process tree.
            # This works no matter which AI tool (or script) spawned it, but it
            # is best-effort (polling race), not a kernel-level block.
            kill = v.decision == "block" and (
                pid in agent_tree or self._job is not None
                or any(f["rule"] in EDITOR_KILL_RULES for f in v.findings))
            if kill and all(f["rule"] != rules.SELF_PROTECTION for f in v.findings):
                kill = not self._reviewed(pid, cmd, by_pid, roots)
            if self.enforce and kill:
                killed = 0
                try:
                    killed = procs.terminate_tree(pid)
                except Exception:
                    killed = 0
                if self._job is not None and pid in self._job.pids():
                    # Still there: do not let one process that resists keep going.
                    time.sleep(0.05)
                    if pid in self._job.pids():
                        killed = max(killed, len(self._job.pids()))
                        self._job.terminate()
                        self.log.emit("system", target="agent", decision="alert",
                                      reason="A blocked process could not be ended alone; whole agent stopped")
                if killed > 0:
                    option = rules.allow_option(cmd, v)
                    self.log.emit(
                        "enforcement", target=cmd, decision="blocked",
                        reason="ENFORCED: killed process matching policy - " + v.summary,
                        pid=pid, ppid=p.get("ppid"), name=name, killed=killed,
                        rules=[f["rule"] for f in v.findings], cmd=cmd[:1000],
                        **({"allow": option} if option else {}),
                    )
                    if self.notify:
                        try:
                            self.notify("AgentGuard: blocked an AI action",
                                        "Killed: " + (cmd[:160] if cmd else name))
                        except Exception:
                            pass
                else:
                    self.log.emit(
                        "enforcement", target=cmd, decision="alert",
                        reason="Policy match but the process could not be killed: " + v.summary,
                        pid=pid, ppid=p.get("ppid"), name=name, killed=0,
                        rules=[f["rule"] for f in v.findings], cmd=cmd[:1000],
                    )
                continue

            if v.findings:
                decision = "alert"
                reason = "Observed process matching policy: " + v.summary
            else:
                decision = "info"
                reason = "Child process observed"
            self.log.emit(
                "process", target=cmd, decision=decision, reason=reason,
                pid=pid, ppid=p.get("ppid"), name=name, cmd=cmd[:1000],
            )

    # -- project files -----------------------------------------------------
    def _file_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._file_poll()
            except Exception:
                pass
            self._stop.wait(self._file_interval)

    def _file_poll(self) -> None:
        if self._file_state is None:
            return
        cur = scan_tree(self.project)
        old = self._file_state
        for rel, meta in cur.items():
            if rel not in old:
                self.log.emit("file", target=rel, decision=file_kind(rel),
                              reason="File created", size=meta[1])
            elif old[rel] != meta:
                self.log.emit("file", target=rel, decision=file_kind(rel),
                              reason="File modified", size=meta[1])
        for rel in old:
            if rel not in cur:
                self.log.emit("file", target=rel, decision="info", reason="File deleted")
        self._file_state = cur

    # -- network -----------------------------------------------------------
    def _net_loop(self) -> None:
        if not procs.IS_WINDOWS:
            return
        while not self._stop.is_set():
            try:
                self._net_poll()
            except Exception:
                pass
            self._stop.wait(self._net_interval)

    def _net_poll(self) -> None:
        try:
            out = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"], capture_output=True, text=True,
                timeout=8, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
        except Exception:
            return
        with self._lock:
            desc = set(self._descendants)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP":
                continue
            local, remote, state, pid_s = parts[1], parts[2], parts[3], parts[4]
            if not pid_s.isdigit():
                continue
            pid = int(pid_s)
            if pid not in desc:
                continue
            if state.upper() not in ("ESTABLISHED", "SYN_SENT"):
                continue
            host, _, port = remote.rpartition(":")
            host = host.strip("[]")
            if host in ("0.0.0.0", "::", "*"):
                continue
            key = (pid, host, port)
            if key in self._seen_net:
                continue
            self._seen_net.add(key)
            decision, reason = connection_note(host, port, "TCP")
            self.log.emit("network", target="%s:%s" % (host, port), decision=decision,
                          reason=reason, pid=pid, state=state)

        # UDP endpoints (DNS etc.) - detection only
        try:
            out_udp = subprocess.run(
                ["netstat", "-ano", "-p", "udp"], capture_output=True, text=True,
                timeout=8, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
        except Exception:
            out_udp = ""
        for line in out_udp.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0].upper() != "UDP":
                continue
            remote, pid_s = parts[2], parts[3]
            if not pid_s.isdigit():
                continue
            pid = int(pid_s)
            if pid not in desc:
                continue
            if remote in ("*:*", "0.0.0.0:0", "[::]:0") or remote.endswith(":0"):
                continue
            host, _, port = remote.rpartition(":")
            host = host.strip("[]")
            if host in ("0.0.0.0", "::", "*", ""):
                continue
            key = ("udp", pid, host, port)
            if key in self._seen_net:
                continue
            self._seen_net.add(key)
            decision, reason = connection_note(host, port, "UDP")
            self.log.emit("network", target="%s:%s (udp)" % (host, port),
                          decision=decision, reason=reason, pid=pid, proto="udp")
