"""Start a process as another local user while keeping control of it (Windows, ctypes only).

The guard stays in your account. The agent is created suspended, put into a job
object that only the guard has a handle to, and then resumed. The job is what makes
the control reliable: everything the agent starts normally lands in it, and it can be
ended as a whole even if a single process locks the guard out.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import subprocess
import time

LOGON_WITH_PROFILE = 1
LOGON_NETCREDENTIALS_ONLY = 2  # same user, password not checked: used by the tests
CREATE_SUSPENDED = 0x4
CREATE_NEW_CONSOLE = 0x10
MAX_CMDLINE = 1023  # CreateProcessWithLogonW limit

LOGON_ERRORS = {
    1326: "wrong password",
    1327: "this account has a restriction (for example an empty password)",
    1330: "the password has expired",
    1331: "the account is disabled",
    1385: "this account is not allowed to sign in here",
    1907: "the password must be changed first",
    1909: "the account is locked; wait a while and try again",
}

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv = ctypes.WinDLL("advapi32", use_last_error=True)


class _STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("r", wt.LPWSTR), ("desktop", wt.LPWSTR), ("title", wt.LPWSTR),
                ("x", wt.DWORD), ("y", wt.DWORD), ("xs", wt.DWORD), ("ys", wt.DWORD),
                ("xc", wt.DWORD), ("yc", wt.DWORD), ("fill", wt.DWORD), ("flags", wt.DWORD),
                ("show", wt.WORD), ("cb2", wt.WORD), ("r2", ctypes.c_void_p),
                ("stdin", wt.HANDLE), ("stdout", wt.HANDLE), ("stderr", wt.HANDLE)]


class _PROCINFO(ctypes.Structure):
    _fields_ = [("process", wt.HANDLE), ("thread", wt.HANDLE), ("pid", wt.DWORD), ("tid", wt.DWORD)]


class _BASIC_LIMITS(ctypes.Structure):
    _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", wt.DWORD),
                ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", wt.DWORD),
                ("f", ctypes.c_size_t), ("g", wt.DWORD), ("h", wt.DWORD)]


class _EXT_LIMITS(ctypes.Structure):
    _fields_ = [("basic", _BASIC_LIMITS), ("io", ctypes.c_uint64 * 6), ("m", ctypes.c_size_t * 4)]


def _fn(dll, name, restype, *argtypes):
    f = getattr(dll, name)
    f.restype, f.argtypes = restype, argtypes
    return f


_P = ctypes.c_void_p
_LogonUser = _fn(_adv, "LogonUserW", wt.BOOL, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, wt.DWORD, _P)
_CreateProcessWithLogon = _fn(_adv, "CreateProcessWithLogonW", wt.BOOL, wt.LPCWSTR, wt.LPCWSTR,
                              wt.LPCWSTR, wt.DWORD, wt.LPCWSTR, wt.LPWSTR, wt.DWORD, _P,
                              wt.LPCWSTR, _P, _P)
_OpenProcessToken = _fn(_adv, "OpenProcessToken", wt.BOOL, wt.HANDLE, wt.DWORD, _P)
_GetTokenInformation = _fn(_adv, "GetTokenInformation", wt.BOOL, wt.HANDLE, ctypes.c_int, _P, wt.DWORD, _P)
_SetTokenInformation = _fn(_adv, "SetTokenInformation", wt.BOOL, wt.HANDLE, ctypes.c_int, _P, wt.DWORD)
_SidToString = _fn(_adv, "ConvertSidToStringSidW", wt.BOOL, _P, _P)
_SddlToSd = _fn(_adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wt.BOOL, wt.LPCWSTR,
                wt.DWORD, _P, _P)
_GetSdDacl = _fn(_adv, "GetSecurityDescriptorDacl", wt.BOOL, _P, _P, _P, _P)
_CurrentProcess = _fn(_k32, "GetCurrentProcess", wt.HANDLE)
_CloseHandle = _fn(_k32, "CloseHandle", wt.BOOL, wt.HANDLE)
_LocalFree = _fn(_k32, "LocalFree", _P, _P)
_CreateJob = _fn(_k32, "CreateJobObjectW", wt.HANDLE, _P, wt.LPCWSTR)
_SetJobInfo = _fn(_k32, "SetInformationJobObject", wt.BOOL, wt.HANDLE, ctypes.c_int, _P, wt.DWORD)
_QueryJob = _fn(_k32, "QueryInformationJobObject", wt.BOOL, wt.HANDLE, ctypes.c_int, _P, wt.DWORD, _P)
_AssignJob = _fn(_k32, "AssignProcessToJobObject", wt.BOOL, wt.HANDLE, wt.HANDLE)
_TerminateJob = _fn(_k32, "TerminateJobObject", wt.BOOL, wt.HANDLE, wt.UINT)
_TerminateProcess = _fn(_k32, "TerminateProcess", wt.BOOL, wt.HANDLE, wt.UINT)
_ResumeThread = _fn(_k32, "ResumeThread", wt.DWORD, wt.HANDLE)
_Wait = _fn(_k32, "WaitForSingleObject", wt.DWORD, wt.HANDLE, wt.DWORD)
_ExitCode = _fn(_k32, "GetExitCodeProcess", wt.BOOL, wt.HANDLE, _P)


def _fail(what: str) -> OSError:
    code = ctypes.get_last_error()
    return OSError("%s: %s (error %d)" % (what, LOGON_ERRORS.get(code) or ctypes.FormatError(code), code))


def check_password(user: str, password: str) -> int:
    """0 when the password is right, otherwise the Windows error code."""
    token = wt.HANDLE()
    if not _LogonUser(user, ".", password, 2, 0, ctypes.byref(token)):
        return ctypes.get_last_error()
    _CloseHandle(token)
    return 0


def current_sid() -> str:
    token = wt.HANDLE()
    if not _OpenProcessToken(_CurrentProcess(), 0x8, ctypes.byref(token)):
        raise _fail("OpenProcessToken")
    try:
        buf, n = ctypes.create_string_buffer(256), wt.DWORD()
        if not _GetTokenInformation(token, 1, buf, len(buf), ctypes.byref(n)):
            raise _fail("GetTokenInformation")
        text = wt.LPWSTR()
        if not _SidToString(_P.from_buffer(buf), ctypes.byref(text)):
            raise _fail("ConvertSidToStringSid")
        value = text.value
        _LocalFree(ctypes.cast(text, _P))
        return value
    finally:
        _CloseHandle(token)


def let_guard_see_children(guard_sid: str) -> None:
    """Runs in the agent's account: processes started from here on can be read and
    ended by the guard's account. Without this Windows hides them from another user."""
    sd, dacl = _P(), _P()
    present, defaulted = wt.BOOL(), wt.BOOL()
    sddl = "D:" + "".join("(A;;GA;;;%s)" % s for s in ("SY", current_sid(), guard_sid))
    if not _SddlToSd(sddl, 1, ctypes.byref(sd), None):
        raise _fail("bad guard SID")
    token = wt.HANDLE()
    try:
        _GetSdDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted))
        if not _OpenProcessToken(_CurrentProcess(), 0x80 | 0x8, ctypes.byref(token)):
            raise _fail("OpenProcessToken")
        size = ctypes.cast(dacl, ctypes.POINTER(wt.WORD))[1]  # ACL.AclSize
        if not _SetTokenInformation(token, 6, ctypes.byref(dacl), ctypes.sizeof(_P) + size):
            raise _fail("SetTokenInformation")
    finally:
        if token:
            _CloseHandle(token)
        _LocalFree(sd)


class UserProcess:
    """The parts of subprocess.Popen that runner needs, for a process of another user."""

    def __init__(self, user: str, password: str, argv: list[str], cwd: str,
                 logon_flags: int = LOGON_WITH_PROFILE):
        cmdline = subprocess.list2cmdline(argv)
        if len(cmdline) > MAX_CMDLINE:
            raise ValueError("the agent command is too long (Windows allows %d characters here)" % MAX_CMDLINE)
        self.job = _CreateJob(None, None)
        if not self.job:
            raise _fail("CreateJobObject")
        limits = _EXT_LIMITS()
        limits.basic.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE: no guard, no agent
        si, pi = _STARTUPINFO(), _PROCINFO()
        si.cb = ctypes.sizeof(si)
        self.handle = self._thread = None
        try:
            if not _SetJobInfo(self.job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                raise _fail("SetInformationJobObject")
            if not _CreateProcessWithLogon(
                    user, ".", password, logon_flags, None, ctypes.create_unicode_buffer(cmdline),
                    CREATE_SUSPENDED | CREATE_NEW_CONSOLE, None, cwd, ctypes.byref(si), ctypes.byref(pi)):
                raise _fail("could not start as " + user)
            self.handle, self._thread, self.pid = pi.process, pi.thread, int(pi.pid)
            if not _AssignJob(self.job, self.handle):
                err = _fail("could not put the agent under guard control")
                _TerminateProcess(self.handle, 1)
                raise err
        except OSError:
            self.close()
            raise

    def resume(self) -> None:
        if self._thread:
            _ResumeThread(self._thread)
            _CloseHandle(self._thread)
            self._thread = None

    def pids(self) -> set[int]:
        """Every process in the job, whoever its parent is."""
        size = 4096
        buf = (ctypes.c_size_t * size)()  # header is two DWORDs == one slot on 64-bit
        if not self.job or not _QueryJob(self.job, 3, buf, ctypes.sizeof(buf), None):
            return set()
        header = ctypes.cast(buf, ctypes.POINTER(wt.DWORD))
        offset = 8 // ctypes.sizeof(ctypes.c_size_t)
        return {int(buf[offset + i]) for i in range(min(header[1], size - offset))}

    def poll(self):
        if _Wait(self.handle, 0) != 0:
            return None
        code = wt.DWORD()
        _ExitCode(self.handle, ctypes.byref(code))
        return ctypes.c_int32(code.value).value

    def wait(self, timeout: float | None = None):
        end = None if timeout is None else time.monotonic() + timeout
        while True:  # short sleeps, so Ctrl+C works
            rc = self.poll()
            if rc is not None:
                return rc
            if end is not None and time.monotonic() > end:
                raise subprocess.TimeoutExpired("agent", timeout)
            time.sleep(0.15)

    def terminate(self) -> None:
        if self.job:
            _TerminateJob(self.job, 1)

    kill = terminate

    def close(self) -> None:
        """End whatever the agent left running and release the handles."""
        self.terminate()
        for name in ("_thread", "handle", "job"):
            h = getattr(self, name, None)
            if h:
                _CloseHandle(h)
                setattr(self, name, None)
