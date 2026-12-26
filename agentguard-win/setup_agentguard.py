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
from agwin.state import VERSION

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
        for name, value in (("DisplayName", APP), ("DisplayVersion", VERSION), ("Publisher", "MHKDAMSARA"),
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
    import ctypes
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog

    blue, dark, ink, muted, red = "#0b57d0", "#0846ab", "#10203a", "#53627a", "#b3261e"
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.title("AgentGuard Setup")
    root.configure(bg="white")
    root.resizable(False, False)
    scale = root.winfo_fpixels("1i") / 96
    px = lambda n: int(round(n * scale))
    font = lambda size, bold=False: tkfont.Font(root, family="Segoe UI", size=-px(size), weight="bold" if bold else "normal")
    normal = font(14)

    def label(parent, text, fg=ink, f=normal, bg="white"):
        return tk.Label(parent, text=text, bg=bg, fg=fg, font=f, anchor="w", justify="left", wraplength=px(500))

    def button(parent, text, action, bg, fg, over):
        return tk.Button(parent, text=text, command=action, bg=bg, fg=fg, activebackground=over, activeforeground=fg,
                         disabledforeground="#c9d8f0", relief="flat", bd=0, font=font(14, True), padx=px(18), pady=px(6),
                         cursor="hand2")

    head = tk.Frame(root, bg=blue)
    head.pack(fill="x")
    try:
        size = min((56, 84), key=lambda n: abs(n - 56 * scale))
        root.shield = tk.PhotoImage(master=root, file=str(resource("shield-%d.png" % size)))
        root.iconbitmap(default=str(resource("agentguard.ico")))
        tk.Label(head, image=root.shield, bg=blue).pack(side="left", padx=(px(28), px(18)), pady=px(24))
    except tk.TclError:
        pass  # only decoration
    names = tk.Frame(head, bg=blue)
    names.pack(side="left", padx=(0, px(28)))
    label(names, "AgentGuard %s" % VERSION, "white", font(24, True), blue).pack(anchor="w")
    label(names, "Protects this PC from what AI agents do", "#d5e5ff", normal, blue).pack(anchor="w")

    body = tk.Frame(root, bg="white")
    body.pack(fill="both", padx=px(28), pady=(px(22), px(24)))
    default_dir = str(Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "AgentGuard")
    label(body, "Install folder").pack(anchor="w")
    row = tk.Frame(body, bg="white")
    row.pack(fill="x", pady=(px(5), px(14)))
    entry = tk.Entry(row, width=48, font=normal, relief="solid", bd=1, fg=ink)
    entry.insert(0, default_dir)
    entry.pack(side="left", fill="both", expand=True)

    def browse():
        d = filedialog.askdirectory(initialdir=entry.get() or default_dir)
        if d:
            entry.delete(0, "end")
            entry.insert(0, d)

    button(row, "Browse", browse, "#e2edff", blue, "#d0e1fd").pack(side="left", padx=(px(8), 0))
    launch_var = tk.BooleanVar(value=True)
    tk.Checkbutton(body, text="Open AgentGuard after installing", variable=launch_var, bg="white", fg=ink,
                   activebackground="white", font=normal).pack(anchor="w")
    status = label(body, "No administrator rights needed. Installs for your Windows account only.", muted)
    status.pack(anchor="w", pady=(px(14), px(16)))

    def do_install():
        btn.config(state="disabled")
        status.configure(text="Installing\u2026 this takes about a minute.", fg=muted)
        root.update()
        try:
            exe = install(Path(entry.get().strip()))
        except Exception as exc:
            status.configure(text="Not installed: %s" % exc, fg=red)
            btn.config(state="normal")
            return
        status.configure(text="AgentGuard %s is installed and running. It starts by itself from now on." % VERSION, fg=blue)
        btn.config(text="Close", command=root.destroy, state="normal")
        root.update()
        if launch_var.get():
            try:
                subprocess.Popen([str(exe)])
            except OSError:
                pass

    btn = button(body, "Install", do_install, blue, "white", dark)
    btn.pack(anchor="w")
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
