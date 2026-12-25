"""AgentGuard Setup - a small installer GUI for the AgentGuard desktop app.

Double-click AgentGuardSetup.exe: choose folder -> Install -> shortcuts are created
(Desktop + Start Menu), background guard autostart is registered and the app opens.
No admin required (installs to %LOCALAPPDATA%\\Programs\\AgentGuard).
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

APP = "AgentGuard"


def resource(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name


def _ps(cmd: str) -> None:
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                       capture_output=True, text=True, timeout=60)
    except Exception:
        pass


def _shortcut(exe: Path, lnk: Path) -> None:
    lnk.parent.mkdir(parents=True, exist_ok=True)
    ps = ("$ws = New-Object -ComObject WScript.Shell; "
          "$s = $ws.CreateShortcut(\"%s\"); $s.TargetPath = \"%s\"; $s.Arguments = \"app\"; "
          "$s.WorkingDirectory = \"%s\"; $s.Description = \"AgentGuard\"; $s.Save()"
          % (lnk, exe, exe.parent))
    _ps(ps)


def install(target: Path) -> Path:
    payload = resource("payload") / "ag.exe"
    if not payload.exists():
        raise FileNotFoundError("payload ag.exe missing in installer bundle")
    target.mkdir(parents=True, exist_ok=True)
    exe = target / "ag.exe"
    shutil.copy2(payload, exe)

    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / "AgentGuard.lnk"
    startmenu = (Path(os.environ.get("APPDATA", str(Path.home()))) / "Microsoft" / "Windows" /
                 "Start Menu" / "Programs" / "AgentGuard.lnk")
    _shortcut(exe, desktop)
    _shortcut(exe, startmenu)

    # register background guard autostart (HKCU Run) with this installed exe
    try:
        subprocess.run([str(exe), "install", "--no-start"], capture_output=True, text=True, timeout=60)
    except Exception:
        pass
    return exe


def make_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox

    root = tk.Tk()
    root.title("AgentGuard Setup")
    root.geometry("560x340")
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
        status.configure(text="Installed. Shortcuts created on the Desktop and Start Menu.\n%s" % exe)
        root.update()
        if launch_var.get():
            try:
                subprocess.Popen([str(exe), "app"])
            except Exception:
                pass
        btn.config(state="normal")

    btn = tk.Button(root, text="Install", width=16, command=do_install)
    btn.pack(anchor="w", padx=24, pady=(14, 0))

    tk.Label(root, text="No admin needed. Installs for the current user only.",
             fg="#888").pack(anchor="w", padx=24, pady=(14, 0))
    root.mainloop()


if __name__ == "__main__":
    try:
        (Path(os.environ.get("TEMP", ".")) / "agsetup_debug.txt").write_text(repr({"argv": sys.argv, "meipass": getattr(sys, "_MEIPASS", None), "payload": [p.name for p in resource("payload").glob("*")]}), encoding="utf-8")
    except Exception:
        pass
    if "--silent" in sys.argv:
        target = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "AgentGuard"
        exe = install(target)
        print("installed:", exe)
    else:
        make_gui()
