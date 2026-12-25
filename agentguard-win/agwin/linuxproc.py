"""Linux process provider using /proc (works in WSL/Linux)."""
from __future__ import annotations

import os
import signal


def iter_processes() -> list[dict]:
    out: list[dict] = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for nm in names:
        if not nm.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % nm, "r", encoding="utf-8", errors="replace") as f:
                stat = f.read()
            r = stat.rfind(")")
            l = stat.find("(")
            comm = stat[l + 1:r] if l >= 0 and r > l else nm
            rest = stat[r + 2:].split()
            ppid = int(rest[1])
            out.append({"pid": int(nm), "ppid": ppid, "name": (comm or nm) + ".exe"})
        except (OSError, ValueError, IndexError):
            continue
    return out


def get_cmdline(pid: int):
    try:
        with open("/proc/%d/cmdline" % int(pid), "rb") as f:
            data = f.read()
        if not data:
            return None
        return data.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except OSError:
        return None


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
