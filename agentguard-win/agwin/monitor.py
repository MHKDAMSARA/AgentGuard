from __future__ import annotations

import os
import re
import threading
import time
from pathlib import Path

from . import detect, netinfo, procs, reviews, rules, tools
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
    try:
        if rules.SENSITIVE_PATH_RE.search("\\" + rel.replace("/", "\\")):
            return "alert"
        return "info"
    except Exception:
        return "info"


WEB_PORTS = {("TCP", 80), ("TCP", 443), ("UDP", 443)}
INTERPRETER_RE = re.compile(r"(?i)^(?:node|bun|deno|pythonw?[\d.]*|py|ruby|perl|java|javaw|powershell|pwsh|cmd|bash|sh|wsl)(?:\.exe)?$")
BROWSER_RE = re.compile(r"(?i)^[a-z]:\\Program Files(?: \(x86\))?\\.+\\(?:chrome|msedge|msedgewebview2|firefox|brave|opera|vivaldi)\.exe$")
UNKNOWN_WEB = "Web connection to an address that is not an allowed website (%s, detection only)"


def connection_note(ip, port: int, proto: str, own_program=False, allowed=lambda ip: False, dns=()) -> tuple:
    if ip.is_loopback:
        return "info", "Loopback %s connection observed" % proto
    if port == 53:
        if ip in dns:
            return "info", "DNS request to this PC's own server observed (%s)" % proto
        return "alert", "Connection on the DNS port to a server this PC does not use (%s, detection only)" % proto
    if (proto, port) in WEB_PORTS:
        if own_program:
            return "info", "Web connection of the agent, editor or browser observed (%s)" % proto
        if allowed(ip):
            return "info", "Web connection to an allowed website observed (%s)" % proto
        return "alert", UNKNOWN_WEB % proto
    return "alert", "External %s connection on an unusual port (detection only)" % proto


EDITOR_DATA = {"code.exe": "Code", "cursor.exe": "Cursor", "windsurf.exe": "Windsurf"}


def editor_upkeep(program: str, cmd: str, parent_program: str) -> bool:
    argv = detect.split_cmdline(cmd)
    data = EDITOR_DATA.get(os.path.basename(parent_program).lower())
    base = os.environ.get("APPDATA")
    if not data or not base or len(argv) != 3 or argv[2].lower() != "/reset":
        return False
    if os.path.normcase(program) != os.path.normcase(tools.system("icacls")) or not os.path.isabs(argv[1]):
        return False
    folder = os.path.normcase(os.path.realpath(os.path.join(base, data)))
    return os.path.normcase(os.path.realpath(argv[1])).startswith(folder + os.sep)


class Monitor:
    def __init__(self, home, session, project, log: EventLog, policy: dict,
                 enforce: bool = False, scope=None, notify=None):
        self.home = Path(home)
        self.session = session
        self.project = Path(project) if project else None
        self.log = log
        self.policy = policy
        self.enforce = enforce
        self.notify = notify
        self.scope = list(scope) if scope else None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._roots: set[int] = set()
        self._nodes: dict[tuple, dict] = {}
        self._root_keys: dict[int, tuple] = {}
        self._descendants: dict[int, tuple] = {}
        self._known: set[tuple] = set()
        self._own_programs: set[str] = set()
        self._websites = netinfo.AllowedAddresses()
        self._told_web: set[tuple] = set()
        self._net_told: set[str] = set()
        self._file_state: dict[str, tuple[int, int]] | None = None
        self._seen_net: set[tuple] = set()
        self._proc_interval = 0.12 if enforce else 0.35
        self._file_interval = 0.7
        self._net_interval = 1.2
        self.started = False
        self._job = None
        self._agent_seen = False
        self._editors: set[int] = set()
        self._user_allowed: set[tuple] = set()

    def control(self, job) -> None:
        self._job = job

    def start(self, agent_pid) -> None:
        if isinstance(agent_pid, (list, tuple, set)):
            self._roots = {int(x) for x in agent_pid}
        else:
            self._roots = {int(agent_pid)}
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
        pid = int(pid)
        with self._lock:
            if editor:
                self._editors.add(pid)
            self._roots.add(pid)
            self._root_keys.pop(pid, None)

    def remove_root(self, pid: int) -> None:
        with self._lock:
            self._roots.discard(int(pid))
            self._editors.discard(int(pid))
            self._root_keys.pop(int(pid), None)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=3.0)
        try:
            self._file_poll()
        except Exception:
            pass
        self.log.flush()
        self.started = False

    def _reviewed(self, pid: int, cmd: str, by_pid: dict, stop: set[int]) -> bool:
        rest, _by_user = reviews.match_shell(cmd)
        if rest is not None and rules.check_command(rest, self.policy).decision != "block":
            return True
        if reviews.user_allowed_program(cmd):
            return True
        ids = {x["id"] for x in self.policy.get("allow_exact", [])}
        seen = {pid}
        pid = by_pid.get(pid, {}).get("ppid")
        while pid in by_pid and pid not in stop and pid not in seen:
            seen.add(pid)
            cmd = by_pid[pid].get("cmd") or procs.get_cmdline(pid) or ""
            key = (pid, by_pid[pid].get("started", 0))
            if key in self._user_allowed or reviews.match_shell(cmd)[1] or rules.action_id(cmd) in ids:
                self._user_allowed.add(key)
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

    def _follow(self, proc_list: list[dict], roots: set[int], editors: set[int]) -> dict[int, tuple]:
        now = procs.now()
        keys = {p["pid"]: (p["pid"], p.get("started") or 0) for p in proc_list}
        by_pid = {p["pid"]: p for p in proc_list}
        children: dict[int, list[dict]] = {}
        for p in proc_list:
            children.setdefault(p["ppid"], []).append(p)
        nodes = self._nodes
        for pid in roots & set(keys):
            if self._root_keys.setdefault(pid, keys[pid]) != keys[pid]:
                continue
            node = nodes.setdefault(keys[pid], {"pid": pid, "ppid": by_pid[pid]["ppid"], "parent": None, "cmd": ""})
            role = "editor" if pid in editors else "agent"
            if node.get("role") != role:
                node["role"] = role
                path = procs.image_path(pid)
                if path and not INTERPRETER_RE.match(os.path.basename(path)):
                    self._own_programs.add(path.lower())
        stack = list(nodes)
        while stack:
            key = stack.pop()
            running = keys.get(key[0]) == key
            if not running:
                gone = nodes[key].setdefault("gone", now)
            if not running and key[0] in keys:
                continue
            for p in children.get(key[0], []):
                if p["pid"] == os.getpid():
                    continue
                if not running and (p.get("started") or 0) > gone:
                    continue
                child = keys[p["pid"]]
                if child == key:
                    continue
                if child not in nodes:
                    nodes[child] = {"pid": p["pid"], "ppid": key[0], "parent": key, "cmd": ""}
                    stack.append(child)
                elif nodes[child]["parent"] is None and nodes[child].get("role") is None:
                    nodes[child]["parent"] = key
        if self._job is not None:
            for pid in self._job.pids():
                if pid in keys:
                    nodes.setdefault(keys[pid], {"pid": pid, "ppid": by_pid[pid]["ppid"], "parent": None, "cmd": ""})
        live = {key[0]: key for key in nodes if keys.get(key[0]) == key}
        keep = set()
        for key in live.values():
            while key in nodes and key not in keep:
                keep.add(key)
                key = nodes[key]["parent"]
        for key in set(nodes) - keep:
            del nodes[key]
        return live

    def _is_agents(self, key) -> bool:
        seen = set()
        while key in self._nodes and key not in seen:
            seen.add(key)
            role = self._nodes[key].get("role")
            if role:
                return role == "agent"
            key = self._nodes[key]["parent"]
        return False

    def _proc_poll(self) -> None:
        with self._lock:
            roots = set(self._roots)
            editors = set(self._editors)
        if not roots and not self._nodes:
            return
        proc_list = procs.iter_processes()
        if not proc_list:
            return
        live = self._follow(proc_list, roots, editors)
        by_pid = {p["pid"]: p for p in proc_list}
        with self._lock:
            self._descendants = dict(live)
        running = set(live.values())
        self._known &= running
        self._user_allowed &= set(self._nodes)
        self._known |= {k for k in running if self._nodes[k].get("role")}

        new = running - self._known
        for key in sorted(new, key=lambda k: (self._nodes[k]["ppid"] not in roots, k)):
            pid = key[0]
            p = by_pid[pid]
            name = p.get("name") or ""
            self._known.add(key)
            if name.lower() == "conhost.exe":
                continue
            cmd = procs.get_cmdline(pid)
            self._nodes[key]["cmd"] = cmd or ""
            if self._job is not None:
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
                continue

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

            kill = v.decision == "block" and (
                self._is_agents(key) or self._job is not None
                or any(f["rule"] in EDITOR_KILL_RULES for f in v.findings))
            if kill and all(f["rule"] != rules.SELF_PROTECTION for f in v.findings):
                family = {n["pid"]: {"ppid": n["ppid"], "cmd": n["cmd"], "started": k[1]}
                          for k, n in self._nodes.items() if n["pid"] not in live or k in running}
                kill = not self._reviewed(pid, cmd, family, roots)
            parent = procs.image_path(self._nodes[key]["ppid"]) if kill else ""
            if kill and parent.lower() in self._own_programs and not self._is_agents(key) \
                    and editor_upkeep(procs.image_path(pid), cmd, parent):
                self.log.emit("process", target=cmd, decision="info", pid=pid, ppid=p.get("ppid"), name=name,
                              reason="The editor resets permissions in its own data folder")
                continue
            if self.enforce and kill:
                killed = 0
                try:
                    killed = procs.terminate_tree(pid)
                except Exception:
                    killed = 0
                if self._job is not None and pid in self._job.pids():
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

    def _net_loop(self) -> None:
        if not procs.IS_WINDOWS:
            return
        while not self._stop.is_set():
            try:
                self.log.flush()
                self._net_poll()
            except Exception:
                pass
            self._stop.wait(self._net_interval)

    def _net_poll(self) -> None:
        with self._lock:
            tree = dict(self._descendants)
        running = set(tree.values())
        self._seen_net = {k for k in self._seen_net if k[0] in running}
        if not tree:
            return
        dns = None
        for proto, read in (("TCP", netinfo.tcp_connections), ("UDP", netinfo.udp_connections)):
            try:
                found = read()
            except Exception as exc:
                self._net_failed(proto, exc)
                continue
            for pid, ip, port, *state in found:
                if pid not in tree:
                    continue
                key = (tree[pid], proto, ip, port)
                if key in self._seen_net:
                    continue
                if port == 53 and dns is None:
                    dns = netinfo.dns_servers()
                self._net_event(key, dns or (), state[0] if state else "")
                self._seen_net.add(key)

    def _net_failed(self, proto: str, exc: Exception) -> None:
        if proto not in self._net_told:
            self._net_told.add(proto)
            self.log.emit("system", target="network monitor", decision="alert",
                       reason="%s connections cannot be read: %s" % (proto, exc))

    def _net_event(self, key: tuple, dns, state: str) -> None:
        (pid, _started), proto, ip, port = key
        path = procs.image_path(pid)
        own = (path.lower() in self._own_programs or bool(BROWSER_RE.match(path))
               or bool(self._nodes.get(key[0], {}).get("role")))
        decision, reason = connection_note(
            ip, port, proto, own, lambda x: self._websites.contains(x, self.policy.get("allow_hosts", [])), dns)
        if reason == UNKNOWN_WEB % proto:
            told = (path.lower() or pid, ip, port)
            if told in self._told_web:
                decision, reason = "info", "Again: " + reason
            self._told_web.add(told)
        host = "[%s]" % ip if ip.version == 6 else str(ip)
        extra = {"state": state} if state else {"proto": "udp"}
        self.log.emit("network", target="%s:%s%s" % (host, port, " (udp)" if proto == "UDP" else ""),
                   decision=decision, reason=reason, pid=pid,
                   name=os.path.basename(path), **extra)
