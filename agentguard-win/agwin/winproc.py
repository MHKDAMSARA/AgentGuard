"""Windows process enumeration (toolhelp + PEB command line) using pure ctypes.

No third-party packages. Works for same-user processes; protected processes
simply come back with cmdline=None. Windows only.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    PROCESS_TERMINATE = 0x0001

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", wt.LONG),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    class _PBI(ctypes.Structure):
        _fields_ = [
            ("Reserved1", ctypes.c_void_p),
            ("PebBaseAddress", ctypes.c_void_p),
            ("Reserved2", ctypes.c_void_p * 2),
            ("UniqueProcessId", ctypes.c_void_p),
            ("Reserved3", ctypes.c_void_p),
        ]

    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [
            ("Length", wt.USHORT),
            ("MaximumLength", wt.USHORT),
            ("Buffer", ctypes.c_void_p),
        ]

    _kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    _kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wt.BOOL
    _kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wt.BOOL
    _kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _kernel32.OpenProcess.restype = wt.HANDLE
    _kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    _kernel32.ReadProcessMemory.restype = wt.BOOL
    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, wt.ULONG, ctypes.c_void_p,
                                                 wt.ULONG, ctypes.POINTER(wt.ULONG)]
    _ntdll.NtQueryInformationProcess.restype = wt.LONG
    _kernel32.GetProcessTimes.argtypes = [wt.HANDLE] + [ctypes.POINTER(wt.FILETIME)] * 4
    _kernel32.GetProcessTimes.restype = wt.BOOL
    _kernel32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(wt.FILETIME)]
    _kernel32.GetSystemTimeAsFileTime.restype = None
    _kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
    _kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
    _kernel32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    _kernel32.TerminateProcess.restype = wt.BOOL


def _creation_time(pid: int) -> int:
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return 0
    try:
        t = [wt.FILETIME() for _ in range(4)]
        if not _kernel32.GetProcessTimes(h, *[ctypes.byref(x) for x in t]):
            return 0
        return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime
    finally:
        _kernel32.CloseHandle(h)


def _drop_false_parents(procs: list[dict]) -> None:
    """Windows gives the number of an ended process to a new one. A "parent" that is younger
    than its child is such a newcomer; without this check its tree would include, and
    terminate_tree would end, programs that have nothing to do with it.
    Also adds "started" (0 when not readable): number and start time together name a process."""
    for p in procs:
        p["started"] = _creation_time(p["pid"])
    times = {p["pid"]: p["started"] for p in procs}
    for p in procs:
        parent, own = times.get(p["ppid"], 0), times.get(p["pid"], 0)
        if parent and own and parent > own:
            p["ppid"] = 0


def iter_processes() -> list[dict]:
    """List all processes: [{pid, ppid, name, started}] (no command lines).

    ppid can be the number of a parent that has ended; it is 0 when that number was given
    to another process since."""
    if not IS_WINDOWS:
        raise RuntimeError("winproc is Windows-only")
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap is None or snap == ctypes.c_void_p(-1).value:
        return []
    out: list[dict] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append({"pid": int(entry.th32ProcessID),
                        "ppid": int(entry.th32ParentProcessID),
                        "name": entry.szExeFile})
            ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)
    _drop_false_parents(out)
    return out


def now() -> int:
    """The current time in the unit of "started"."""
    t = wt.FILETIME()
    _kernel32.GetSystemTimeAsFileTime(ctypes.byref(t))
    return (t.dwHighDateTime << 32) | t.dwLowDateTime


def image_path(pid: int) -> str:
    """Full path of the program file, "" when not readable."""
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return ""
    try:
        size = wt.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        return buf.value if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else ""
    finally:
        _kernel32.CloseHandle(h)


def terminate_tree(root_pid: int) -> int:
    """Terminate a process and all of its current descendants.

    Returns how many processes actually accepted TerminateProcess. This is the
    agent-agnostic enforcement primitive: it does not care which AI tool (or
    any other program) started the process.
    """
    if not IS_WINDOWS:
        return 0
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
        if cur == os.getpid():
            continue  # never the guard itself
        targets.append(cur)
        stack.extend(children.get(cur, []))
    killed = 0
    for pid in targets:
        h = _kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
        if not h:
            continue
        try:
            if _kernel32.TerminateProcess(h, 1):
                killed += 1
        finally:
            _kernel32.CloseHandle(h)
    return killed


def _read_mem(h, addr: int, size: int):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = _kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))
    if not ok or got.value != size:
        return None
    return buf.raw


def get_cmdline(pid: int):
    """Return the full command line of a process, or None if unreadable."""
    if not IS_WINDOWS:
        return None
    h = None
    for access in (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                   PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ):
        h = _kernel32.OpenProcess(access, False, int(pid))
        if h:
            break
    if not h:
        return None
    try:
        pbi = _PBI()
        status = _ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi),
                                                  ctypes.sizeof(pbi), None)
        if status != 0 or not pbi.PebBaseAddress:
            return None
        pt = ctypes.sizeof(ctypes.c_void_p)
        raw = _read_mem(h, pbi.PebBaseAddress + (0x20 if pt == 8 else 0x10), pt)
        if not raw:
            return None
        params = int.from_bytes(raw, "little")
        if not params:
            return None
        raw = _read_mem(h, params + (0x70 if pt == 8 else 0x40), ctypes.sizeof(_UNICODE_STRING))
        if not raw:
            return None
        us = _UNICODE_STRING.from_buffer_copy(raw)
        if not us.Length or not us.Buffer:
            return None
        data = _read_mem(h, us.Buffer, us.Length)
        if data is None:
            return None
        return data.decode("utf-16-le", errors="replace")
    except Exception:
        return None
    finally:
        _kernel32.CloseHandle(h)
