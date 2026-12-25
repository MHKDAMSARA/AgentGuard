"""State layout + small JSON helpers for AgentGuard-W.

Everything AgentGuard writes lives under AG_HOME (default: ~/.agentguard-win).
The agent being watched never gets told where that is unless the user sets it.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

APP_NAME = "AgentGuard-W"
VERSION = "1.10.0"
DEFAULT_PORT = 8787


def ag_home() -> Path:
    raw = os.environ.get("AG_HOME")
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".agentguard-win").resolve()


def ensure_dirs(home: Path | str | None = None) -> Path:
    h = Path(home).resolve() if home else ag_home()
    for sub in ("sessions", "snapshots"):
        (h / sub).mkdir(parents=True, exist_ok=True)
    return h


def new_session_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)


def session_dir(home: Path | str, sid: str) -> Path:
    return Path(home) / "sessions" / sid


def session_file(home: Path | str, sid: str) -> Path:
    return session_dir(home, sid) / "session.json"


def session_events_file(home: Path | str, sid: str) -> Path:
    return session_dir(home, sid) / "events.jsonl"


def snapshot_dir(home: Path | str, sid: str) -> Path:
    return Path(home) / "snapshots" / sid


def global_events_file(home: Path | str) -> Path:
    return Path(home) / "events.jsonl"


def write_json(path: Path | str, data) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path | str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def active_file(home: Path | str) -> Path:
    return Path(home) / "active.json"


def read_active(home: Path | str):
    """The most recently started active session (backward-compatible shape)."""
    data = read_json(active_file(home))
    if isinstance(data, dict) and data.get("session"):
        return data
    return None


def list_active(home: Path | str) -> list[dict]:
    """All live active sessions (several agents can run at the same time)."""
    data = read_json(active_file(home))
    if not isinstance(data, dict):
        return []
    sessions = data.get("sessions")
    if isinstance(sessions, dict):
        return [v for v in sessions.values() if isinstance(v, dict) and v.get("session")]
    if data.get("session"):
        return [data]
    return []


def _active_sessions(data: dict | None) -> dict:
    if not isinstance(data, dict):
        return {}
    sessions = data.get("sessions")
    if isinstance(sessions, dict):
        return dict(sessions)
    if data.get("session"):
        return {data["session"]: {k: v for k, v in data.items() if k != "sessions"}}
    return {}


def write_active(home: Path | str, data: dict) -> None:
    cur = read_json(active_file(home))
    sessions = _active_sessions(cur)
    sessions[data["session"]] = data
    alive = {k: v for k, v in sessions.items()
             if k == data["session"] or pid_alive(int(v.get("pid") or 0))}
    out = {"session": data["session"], "sessions": alive}
    out.update({k: v for k, v in data.items() if k != "sessions"})
    write_json(active_file(home), out)


def clear_active(home: Path | str, sid: str | None = None) -> None:
    """Remove one session from the active registry (or all when sid is None)."""
    path = active_file(home)
    cur = read_json(path)
    if not isinstance(cur, dict):
        return
    sessions = _active_sessions(cur)
    if sid is None:
        sessions = {}
    else:
        sessions.pop(sid, None)
    sessions = {k: v for k, v in sessions.items() if pid_alive(int(v.get("pid") or 0))}
    if not sessions:
        try:
            path.unlink()
        except OSError:
            pass
        return
    latest = max(sessions.values(), key=lambda v: str(v.get("started", "")))
    out = {"session": latest["session"], "sessions": sessions}
    out.update({k: v for k, v in latest.items() if k != "sessions"})
    write_json(path, out)


def pid_alive(pid: int) -> bool:
    """Best-effort check whether a process id is alive (no signals sent)."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
        if not h:
            return False
        try:
            code = ctypes.c_ulong(0)
            if k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return True
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def list_sessions(home: Path | str) -> list[str]:
    """Session ids, newest first."""
    base = Path(home) / "sessions"
    if not base.is_dir():
        return []
    items = []
    for d in base.iterdir():
        if d.is_dir() and (d / "session.json").exists():
            items.append((d.stat().st_mtime, d.name))
    items.sort(reverse=True)
    return [name for _, name in items]


def latest_session(home: Path | str) -> str | None:
    ids = list_sessions(home)
    return ids[0] if ids else None


















