from __future__ import annotations

import os
from pathlib import Path


def _system_dir() -> str:
    import ctypes
    buf = ctypes.create_unicode_buffer(260)
    size = ctypes.WinDLL("kernel32").GetSystemDirectoryW(buf, len(buf))
    return buf.value if 0 < size < len(buf) else r"C:\Windows\System32"


def system(name: str) -> str:
    if os.name != "nt":
        return name
    folder = _system_dir()
    if name == "powershell":
        folder = os.path.join(folder, "WindowsPowerShell", "v1.0")
    return os.path.join(folder, name + ".exe")


def find(name: str, avoid=None) -> str | None:
    endings = [""] if os.name != "nt" or name.lower().endswith(".exe") else [
        e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    here = Path(os.path.realpath(os.getcwd()))
    closed = Path(os.path.realpath(avoid)) if avoid else here
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):
            continue
        real = Path(os.path.realpath(folder))
        if real in (here, closed) or avoid and closed in real.parents:
            continue
        for ending in endings:
            path = os.path.join(folder, name + ending)
            if os.path.isfile(path) and (os.name == "nt" or os.access(path, os.X_OK)):
                return path
    return None


def child_env() -> dict:
    return dict(os.environ, NoDefaultCurrentDirectoryInExePath="1")
