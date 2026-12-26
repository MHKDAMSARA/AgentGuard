"""Append-only JSONL audit log.

Schema (fixed, minimal): ts, session, type, target, decision, reason (+ optional detail).
File contents and full prompts are never stored here.
"""
from __future__ import annotations

import hashlib
import json
import threading
from collections import deque
from datetime import datetime
from pathlib import Path

from . import state

DECISIONS = ("info", "allowed", "alert", "blocked")
GENESIS = "0" * 64

_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()
_CHAIN_HEADS: dict[str, str] = {}


def _event_hash(ev_no_hash: dict) -> str:
    """SHA-256 over the canonical JSON of the event (including its 'prev')."""
    payload = json.dumps(ev_no_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _tail_hash(path: Path) -> str:
    """Hash of the last valid line of an existing log (GENESIS for an empty one)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 8192))
            data = f.read().decode("utf-8", errors="replace").strip().splitlines()
        for line in reversed(data):
            try:
                ev = json.loads(line)
                if isinstance(ev, dict) and isinstance(ev.get("hash"), str):
                    return ev["hash"]
            except ValueError:
                continue
    except OSError:
        pass
    return GENESIS


def verify_chain(path) -> tuple[bool, str]:
    """Check every line of a hash-chained JSONL log. Returns (ok, message)."""
    path = Path(path)
    if not path.exists():
        return False, "log not found: %s" % path
    prev = GENESIS
    count = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    return False, "line %d: not valid JSON" % i
                if not isinstance(ev, dict) or "hash" not in ev or "prev" not in ev:
                    return False, "line %d: missing hash chain fields (old un-chained log?)" % i
                if ev.get("prev") != prev:
                    return False, "line %d: prev hash does not match the previous line" % i
                got = ev.pop("hash")
                if _event_hash(ev) != got:
                    return False, "line %d: hash mismatch (event was modified)" % i
                prev = got
                count += 1
    except OSError as exc:
        return False, "cannot read log: %s" % exc
    return True, "%d events verified (hash chain intact)" % count


def _lock_for(path: Path) -> threading.Lock:
    key = str(path)
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[key] = lock
        return lock


def iso_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _clip(value, n: int) -> str:
    s = "" if value is None else str(value)
    s = s.replace("\r", " ").replace("\n", " ")
    if len(s) > n:
        s = s[: n - 1] + "\u2026"
    return s


class EventLog:
    """Writes each event to the global log and to the per-session log."""

    def __init__(self, home: Path | str, session: str, on_block=None):
        self.on_block = on_block  # called with every blocked event
        self.home = Path(home)
        self.session = session
        self.session_file = state.session_events_file(home, session)
        self.global_file = state.global_events_file(home)
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        self.global_file.parent.mkdir(parents=True, exist_ok=True)
        # events a file could not take yet (locked by a program, disk full)
        self._waiting = {p: deque(maxlen=1000) for p in (self.session_file, self.global_file)}

    def emit(self, type_: str, target: str = "", decision: str = "info",
             reason: str = "", **detail) -> dict:
        if decision not in DECISIONS:
            decision = "info"
        ev = {
            "ts": iso_now(),
            "session": self.session,
            "type": type_,
            "target": _clip(target, 300),
            "decision": decision,
            "reason": _clip(reason, 500),
        }
        if detail:
            ev["detail"] = detail
        for path, waiting in self._waiting.items():
            with _lock_for(path):
                waiting.append(ev)
        written = self.flush() or ev
        if decision == "blocked" and self.on_block:
            try:
                self.on_block(written)
            except Exception:
                pass  # the alert is extra
        return written

    def flush(self) -> dict | None:
        """Write what is waiting. An event that cannot be written now is kept for the next call."""
        last = None
        for path, waiting in self._waiting.items():
            with _lock_for(path):
                while waiting:
                    try:
                        last = self._write(path, waiting[0])
                    except OSError:
                        break
                    waiting.popleft()
        return last

    @staticmethod
    def _write(path: Path, ev: dict) -> dict:
        key = str(path)
        chained = dict(ev)
        chained["prev"] = _CHAIN_HEADS.get(key) or _tail_hash(path)
        chained["hash"] = _event_hash(chained)
        line = (json.dumps(chained, ensure_ascii=False) + "\n").encode("utf-8", errors="replace")
        with open(path, "ab", buffering=0) as f:
            start = f.seek(0, 2)
            if f.write(line) != len(line):  # disk full: leave no half line behind
                f.truncate(start)
                raise OSError("log is full")
        _CHAIN_HEADS[key] = chained["hash"]
        return chained


def read_events(path: Path | str, limit: int | None = None) -> list[dict]:
    path = Path(path)
    out: list[dict] = []
    if not path.exists():
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return out
    if limit is not None and limit >= 0:
        out = out[-limit:]
    return out


def read_session_events(home: Path | str, sid: str, limit: int | None = None) -> list[dict]:
    return read_events(state.session_events_file(home, sid), limit=limit)


def count_decisions(events: list[dict]) -> dict:
    counts = {"total": len(events), "blocked": 0, "alert": 0, "allowed": 0, "info": 0}
    for ev in events:
        d = ev.get("decision", "info")
        if d in counts:
            counts[d] += 1
    return counts
