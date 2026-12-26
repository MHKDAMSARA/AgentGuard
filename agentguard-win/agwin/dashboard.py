"""Local live dashboard: stdlib http.server + one static HTML page."""
from __future__ import annotations

import json
import re
import secrets
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import gateway, state
from .events import EventLog, count_decisions, iso_now, read_session_events
from .policy import PolicyError, load_policy

ASSETS = Path(__file__).resolve().parent / "assets"
ZERO_COUNTS = {"total": 0, "blocked": 0, "alert": 0, "allowed": 0, "info": 0}


def resolve_sid(home, explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    active = state.read_active(home)
    if active and active.get("session"):
        return active["session"]
    return state.latest_session(home)


def running_agents(events: list[dict]) -> list[dict]:
    """[{name, pid}] of the agents that were found and have not ended."""
    found: dict = {}
    for e in events:
        detail = e.get("detail") or {}
        if e.get("type") == "agent":
            found[detail.get("pid")] = {"name": detail.get("name", ""), "pid": detail.get("pid")}
        elif e.get("type") == "agent_exit":
            m = re.search(r"\(pid (\d+)\)$", str(e.get("target", "")))
            found.pop(int(m.group(1)) if m else None, None)
    return list(found.values())


def build_state(home, sid: str | None = None) -> dict:
    home = Path(home)
    if sid is None:
        sid = resolve_sid(home)
    meta = state.read_json(state.session_file(home, sid)) if sid else None
    if not isinstance(meta, dict):
        return {"generated": iso_now(), "session": None, "active": False,
                "counts": dict(ZERO_COUNTS), "events": [], "event_total": 0,
                "report": None, "policy": {"allow_hosts": [], "source": "-"}}
    events = read_session_events(home, sid)
    report = state.read_json(state.session_dir(home, sid) / "report.json")
    try:
        policy, source = load_policy(meta.get("project"), home)
        hosts = policy.get("allow_hosts", [])
    except PolicyError as exc:
        hosts, source = [], "error: %s" % exc
    active = bool(meta.get("status") == "running" and state.pid_alive(int(meta.get("pid") or 0)))
    return {
        "generated": iso_now(),
        "session": meta,
        "active": active,
        "counts": count_decisions(events),
        "events": events[-500:],
        # blocks and alerts must not scroll away behind hundreds of ordinary events
        "important": [e for e in events if e.get("decision") in ("blocked", "alert")][-200:],
        "actions": [e for e in events if e.get("type") in ("command", "agent", "agent_exit")][-200:],
        "agents": running_agents(events),
        # each block counts once, under its first rule
        "blocked_rules": Counter(((e.get("detail") or {}).get("rules") or [""])[0]
                                 for e in events if e.get("decision") == "blocked"),
        "event_total": len(events),
        "report": report,
        "policy": {"allow_hosts": hosts, "source": source},
    }


class DashboardServer:
    def __init__(self, home, sid: str | None = None, port: int = 8787, on_block=None):
        self.home = Path(home)
        self.on_block = on_block
        self.sid = sid
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.url: str = ""
        self.view_url: str = ""
        self.token: str = ""
        self.port: int = 0
        self.requested_port = port

    def start(self) -> "DashboardServer":
        home, sid, on_block = self.home, self.sid, self.on_block
        self.token = secrets.token_urlsafe(18)
        token = self.token

        class Handler(BaseHTTPRequestHandler):
            server_version = "AgentGuardW/0.1"

            def log_message(self, fmt, *args):  # keep the terminal clean
                return

            def _send(self, code: int, ctype: str, body: bytes):
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _json(self, obj, code: int = 200):
                self._send(code, "application/json; charset=utf-8",
                           json.dumps(obj, ensure_ascii=False).encode("utf-8"))

            def do_GET(self):
                parsed = urlparse(self.path)
                path = parsed.path
                supplied = parse_qs(parsed.query).get("t", [None])[0] or self.headers.get("X-AG-Token")
                try:
                    if path in ("/", "/index.html"):
                        if supplied != token:
                            self._json({"error": "token required (open the URL printed by ag)"}, 403)
                            return
                        html = (ASSETS / "dashboard.html").read_bytes()
                        self._send(200, "text/html; charset=utf-8", html)
                    elif path == "/api/state":
                        if supplied != token:
                            self._json({"error": "token required"}, 403)
                            return
                        self._json(build_state(home, sid))
                    elif path == "/api/health":
                        self._json({"ok": True, "app": "AgentGuard-W", "time": iso_now()})
                    else:
                        self._json({"error": "not found"}, 404)
                except Exception as exc:  # never kill the server thread
                    try:
                        self._json({"error": str(exc)}, 500)
                    except Exception:
                        pass

            def do_POST(self):
                path = urlparse(self.path).path
                if path != "/api/gate":
                    self._json({"error": "not found"}, 404)
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(min(max(length, 0), 200000))
                    payload = json.loads(raw.decode("utf-8") or "{}")
                    if not isinstance(payload, dict):
                        self._json({"error": "JSON object expected"}, 400)
                        return
                    use_sid = payload.get("session") or sid or resolve_sid(home)
                    meta = state.read_json(state.session_file(home, use_sid)) if use_sid else None
                    if not isinstance(meta, dict):
                        self._json({"error": "no active session"}, 400)
                        return
                    device = meta.get("mode") == "guard"
                    if device and (home / "guard.paused").exists():
                        self._json({"decision": "allow", "summary": "guard paused"})
                        return
                    # device mode: your own policy only, never one from the project folder
                    policy, _src = load_policy(meta.get("project"), home)
                    log = EventLog(home, use_sid, on_block)
                    project = payload.get("project") if device else meta.get("project")
                    result = gateway.gate_request(payload, log, policy, project,
                                                  can_ask=device and payload.get("can_ask") is not False)
                    self._json(result)
                except PolicyError as exc:
                    self._json({"error": "policy: %s" % exc}, 500)
                except Exception as exc:
                    try:
                        self._json({"error": str(exc)}, 500)
                    except Exception:
                        pass

        ports = []
        if self.requested_port:
            ports.append(int(self.requested_port))
        ports.append(0)  # OS-chosen fallback when the requested port is busy
        last_exc = None
        for port in ports:
            try:
                httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
                httpd.daemon_threads = True
                self.httpd = httpd
                self.port = httpd.server_address[1]
                self.url = "http://127.0.0.1:%d" % self.port
                self.view_url = self.url + "/?t=" + self.token
                break
            except OSError as exc:
                last_exc = exc
        if self.httpd is None:
            raise last_exc if last_exc else OSError("cannot start dashboard server")
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="ag-dashboard", daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        if self.httpd is not None:
            try:
                self.httpd.shutdown()
            except Exception:
                pass
            try:
                self.httpd.server_close()
            except Exception:
                pass
        if self.thread is not None:
            self.thread.join(timeout=3)
        self.httpd = None
