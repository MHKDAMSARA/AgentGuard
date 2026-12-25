"""macOS process provider using `ps` (macOS has no /proc).

Written to the same interface as winproc / linuxproc. Not tested on a real Mac
in this environment (no macOS host available).
"""
from __future__ import annotations

import os
import signal
import subprocess


def _ps(args, timeout: int = 15) -> str:
    try:
        r = subprocess.run(["ps"] + args, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def iter_processes() -> list[dict]:
    out: list[dict] = []
    for line in _ps(["-axo", "pid=,ppid=,comm="]).splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        name = os.path.basename(parts[2].strip())
        if not name.lower().endswith(".exe"):
            name += ".exe"   # keep the same name convention as winproc/linuxproc
        out.append({"pid": pid, "ppid": ppid, "name": name})
    return out


def get_cmdline(pid: int):
    out = _ps(["-p", str(int(pid)), "-o", "command="]).strip()
    return out or None


def terminate_tree(root_pid: int) -> int:
    procs = iter_processes()
    children: dict[int, list[int]] = {}
    for p in procs:
        children.setdefault(p["ppid"], []).append(p["pid"])
    stack = [int(root_pid)]
    targets: list[int] = []
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        targets.append(cur)
        stack.extend(children.get(cur, []))
    killed = 0
    for pid in targets:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except OSError:
            pass
    return killed
