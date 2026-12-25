"""Commands the gate has already looked at, so the process watcher agrees with it.

The gate sees the exact command an agent wants to run. The watcher sees the shell that
runs it, with the same words in its command line. Without this list the watcher would
end a command that the gate, or you, had just allowed. Kept in memory only.
"""
from __future__ import annotations

import re
import threading
import time
from collections import deque

from .detect import split_cmdline

KEEP_SECONDS = 600
_EVAL = re.compile(r"\beval '((?:[^']|'\"'\"'|'\\'')*)'")

_lock = threading.Lock()
_items: deque = deque(maxlen=500)


def _norm(command: str) -> str:
    return re.sub(r"</dev/null|\s+", "", re.sub(r"<\s+/dev/null", "</dev/null", command))


def _words(command: str) -> list[str]:
    return re.findall(r"[^\s\"';|&()<>]+", command)


def add(command: str, by_user: bool = False) -> None:
    with _lock:
        _items.append((time.time(), _norm(command), _words(command), by_user))


def clear() -> None:
    with _lock:
        _items.clear()


def _current() -> list:
    now = time.time()
    with _lock:
        return [i for i in _items if now - i[0] < KEEP_SECONDS]


def match_shell(cmdline: str) -> tuple[str | None, bool]:
    """(rest of the shell command line, allowed by the user) for a reviewed command.

    The rest is what the shell runs besides the reviewed command. (None, False) means
    that this is not a shell running a reviewed command.
    """
    items = _current()
    m = None
    if items and "eval '" in cmdline:
        argv = split_cmdline(cmdline)
        m = _EVAL.search(argv[2]) if len(argv) >= 3 and argv[1] == "-c" else None
    if not m:
        return None, False
    command = _norm(m.group(1).replace("'\"'\"'", "'").replace("'\\''", "'"))
    hits = [i for i in items if i[1] == command]
    if not hits:
        return None, False
    return argv[2][:m.start()] + " " + argv[2][m.end():], any(i[3] for i in hits)


def user_allowed_program(cmdline: str) -> bool:
    """True when this program and all its arguments stand in a command you allowed."""
    argv = split_cmdline(cmdline)
    if not argv:
        return False
    name = re.sub(r"(?i)\.exe$", "", re.split(r"[\\/]", argv[0])[-1]).lower()
    want = [name] + [w for a in argv[1:] for w in _words(a)]
    for _t, _n, words, by_user in _current():
        have = [re.sub(r"(?i)\.exe$", "", re.split(r"[\\/]", w)[-1]).lower() for w in words]
        if by_user and any(have[i] == name and words[i + 1:i + len(want)] == want[1:]
                           for i in range(len(words))):
            return True
    return False
