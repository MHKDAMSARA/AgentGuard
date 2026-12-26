"""AgentGuard Setup - a small installer GUI for the AgentGuard desktop app.

Double-click AgentGuardSetup.exe: choose folder -> Install. It creates shortcuts, starts the
background guard now and at every sign-in, and adds the Claude Code hook. Remove it in
Windows Settings > Apps.
No admin required (installs to %LOCALAPPDATA%\\Programs\\AgentGuard).
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from agwin import tools

APP = "AgentGuard"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\AgentGuard"


def resource(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name


def _ps(cmd: str) -> None:
    try:
        subprocess.run([tools.system("powershell"), "-NoProfile", "-NonInteractive", "-Command", cmd],
                       capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW)
    except Exception:
        pass


def _shortcut(exe: Path, lnk: Path) -> None:
    lnk.parent.mkdir(parents=True, exist_ok=True)
    q = lambda p: str(p).replace("'", "''")
    _ps("$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('%s'); "
        "$s.TargetPath = '%s'; $s.WorkingDirectory = '%s'; $s.Description = 'AgentGuard'; $s.Save()"
        % (q(lnk), q(exe), q(exe.parent)))


def _ag(exe: Path, *args: str) -> None:
    r = subprocess.run([str(exe), *args], capture_output=True, text=True, timeout=90,
                       stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    if r.returncode != 0:
        raise RuntimeError("ag %s failed: %s" % (args[0], (r.stderr or r.stdout).strip()[-300:]))


def _close_window(app: Path) -> None:
    """Ask an open AgentGuard window of this folder to close; its program file is in use."""
    import ctypes
    import ctypes.wintypes as wt
    from agwin import winproc
    user32 = ctypes.WinDLL("user32")
    callback = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def look(hwnd, _):
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(wt.HWND(hwnd), ctypes.byref(pid))
        if user32.IsWindowVisible(wt.HWND(hwnd)) and \
                os.path.normcase(winproc.image_path(pid.value)) == os.path.normcase(str(app)):
            user32.PostMessageW(wt.HWND(hwnd), 0x0010, wt.WPARAM(0), wt.LPARAM(0))  # WM_CLOSE
        return True
    user32.EnumWindows(callback(look), 0)


def _in_use(files: list[Path], seconds: float = 8) -> bool:
    """Windows does not let anyone write to a program that is running."""
    end = time.monotonic() + seconds
    while True:
        try:
            for f in files:
                if f.exists():
                    with open(f, "r+b"):
                        pass
            return False
        except OSError:
            if time.monotonic() > end:
                return True
            time.sleep(0.3)


def _make_room(ag: Path, app: Path) -> None:
    """Stop the version that is installed now. When that fails nothing has been changed yet."""
    refused = False
    try:
        _ag(ag, "uninstall")
    except Exception:
        refused = True  # e.g. ended by the running guard
    _close_window(app)
    if not _in_use([ag, app]):
        return
    try:  # back to how it was: start at sign-in, hooks and, if it was stopped, the guard
        _ag(ag, "install", *(["--no-start"] if refused else []))
    except Exception:
        pass
    raise RuntimeError(STILL_RUNNING)


STILL_RUNNING = ("AgentGuard is still running, so nothing was changed. Close its window. Then open this "
                 "installer yourself from File Explorer: AgentGuard does not let an AI agent, or a "
                 "browser an agent opened, replace it.")


def _register_uninstall(target: Path, links: list[Path]) -> None:
    """Entry in Windows Settings > Apps, for this user only."""
    import winreg
    remove = '"%s" uninstall & timeout /t 2 /nobreak >nul & rd /s /q "%s"' % (target / "ag.exe", target)
    remove += "".join(' & del "%s"' % p for p in links)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
        for name, value in (("DisplayName", APP), ("Publisher", "MHKDAMSARA"),
                            ("DisplayIcon", str(target / "AgentGuard.exe")),
                            ("InstallLocation", str(target)),
                            ("UninstallString", 'cmd.exe /d /s /c "%s"' % remove)):
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def install(target: Path) -> Path:
    payload = resource("payload")
    if not (payload / "ag.exe").exists():
        raise FileNotFoundError("program files are missing in this installer")
    if target.exists() and any(target.iterdir()) and not (target / "ag.exe").exists():
        raise ValueError("this folder already contains other files; choose an empty one")
    ag, app = target / "ag.exe", target / "AgentGuard.exe"
    update = ag.exists()
    if update:
        _make_room(ag, app)
    try:
        shutil.copytree(payload, target, dirs_exist_ok=True)
    except Exception:
        if update:
            try:  # rather the old or a mixed version than no guard at all
                _ag(ag, "install")
            except Exception:
                pass
        raise

    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / "AgentGuard.lnk"
    startmenu = (Path(os.environ.get("APPDATA", str(Path.home()))) / "Microsoft" / "Windows" /
                 "Start Menu" / "Programs" / "AgentGuard.lnk")
    _shortcut(app, desktop)
    _shortcut(app, startmenu)
    _register_uninstall(target, [desktop, startmenu])
    _ag(ag, "install")  # start at sign-in + Claude Code hook + start the guard now
    return app


def make_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox

    root = tk.Tk()
    root.title("AgentGuard Setup")
    root.geometry("560x380")
    root.resizable(False, False)

    tk.Label(root, text="AgentGuard", font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=24, pady=(22, 2))
    tk.Label(root, text="Minimal monitoring tool for local AI agents", fg="#666").pack(anchor="w", padx=24)

    frame = tk.Frame(root)
    frame.pack(fill="x", padx=24, pady=(20, 8))

    default_dir = str(Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "AgentGuard")
    tk.Label(frame, text="Install folder").pack(anchor="w")
    entry = tk.Entry(frame, width=62)
    entry.insert(0, default_dir)
    entry.pack(side="left", fill="x", expand=True, pady=4)

    def browse():
        d = filedialog.askdirectory(initialdir=entry.get() or default_dir)
        if d:
            entry.delete(0, "end")
            entry.insert(0, d)

    tk.Button(frame, text="Browse...", command=browse).pack(side="left", padx=(6, 0))

    launch_var = tk.BooleanVar(value=True)
    tk.Checkbutton(root, text="Launch AgentGuard after install", variable=launch_var).pack(anchor="w", padx=24)

    status = tk.Label(root, text="", fg="#0b6b3a", wraplength=500, justify="left")
    status.pack(anchor="w", padx=24, pady=(10, 0))

    def do_install():
        btn.config(state="disabled")
        status.configure(text="Installing...", fg="#666")
        root.update()
        try:
            exe = install(Path(entry.get().strip()))
        except Exception as exc:
            status.configure(text="Install failed: %s" % exc, fg="#a33")
            btn.config(state="normal")
            return
        status.configure(text="Installed. AgentGuard is running and starts by itself from now on.\n%s" % exe)
        root.update()
        if launch_var.get():
            try:
                subprocess.Popen([str(exe)])
            except Exception:
                pass
        btn.config(state="normal")

    btn = tk.Button(root, text="Install", width=16, command=do_install)
    btn.pack(anchor="w", padx=24, pady=(14, 0))

    tk.Label(root, text="No admin needed. Installs for the current user only.",
             fg="#888").pack(anchor="w", padx=24, pady=(14, 0))
    root.mainloop()


if __name__ == "__main__":
    if "--silent" in sys.argv:
        target = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "AgentGuard"
        try:
            install(target)
        except Exception as exc:  # no window here: the exit code tells, the text goes to a file
            try:
                import tempfile
                (Path(tempfile.gettempdir()) / "AgentGuardSetup.log").write_text(str(exc), encoding="utf-8")
            finally:
                sys.exit(1)
    else:
        make_gui()
