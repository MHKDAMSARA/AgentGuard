"""The alert in the corner of the screen when AgentGuard blocked something.

The guard has no window of its own. It writes what was blocked to AG_HOME/alerts.json and
starts `AgentGuard.exe alert`, which takes the file and shows it. That is a separate program,
so trouble with drawing a window can never end the guard.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import state

ASSETS = Path(__file__).resolve().parent / "assets"
WAITING = "alerts.json"
SAME_SECONDS = 30  # agents often try the same thing again at once
MOST = 50

# The rules in everyday words; also used by the app window.
RULES = {
    "destructive_command": "Deletes or changes things that are hard to undo",
    "sensitive_path": "Touches passwords, keys or other secret files",
    "network_egress": "Contacts a website you have not allowed",
    "download_and_execute": "Downloads something and runs it",
    "credential_theft_tool": "Uses a tool that steals passwords",
    "defense_evasion": "Turns off Windows protection",
    "guard_protection": "Tries to change AgentGuard itself",
    "write_outside_project": "Writes outside the project folder",
    "system_path_write": "Writes into a Windows folder",
    "protected_folder": "Touches a folder you protected",
    "policy_custom": "Matches one of your own rules",
    "policy_custom_path": "Touches a path you blocked",
    "recursive_delete": "Deletes a whole folder",
    "package_install": "Installs a package",
    "registry_change": "Changes the Windows registry",
    "service_or_task_change": "Changes a service or scheduled task",
    "execution_policy": "Changes which scripts may run",
    "obfuscation": "Hides what it does",
}

SAMPLE = {"id": "sample", "who": "An AI agent", "title": RULES["recursive_delete"],
          "what": "This is only a test. Nothing was blocked.", "started": False}


def agent_title(agent) -> str:
    from . import hooks
    if agent == "claude":
        return "Claude Code"
    return hooks.AGENTS.get(str(agent), {}).get("title") or "An AI agent"


def describe(ev: dict) -> dict:
    """What the alert says about one blocked event."""
    detail = ev.get("detail") or {}
    known = [RULES[r] for r in detail.get("rules") or [] if r in RULES]
    return {"id": str(ev.get("hash") or time.time_ns()), "who": agent_title(detail.get("agent")),
            "title": known[0] if known else "Not allowed by your rules",
            "what": str(ev.get("target") or "")[:300],
            "started": ev.get("type") == "enforcement"}  # it ran for a moment


def command(*args: str) -> list[str]:
    from . import guard
    base = guard.build_guard_command()[1]
    return base[:base.index("guard")] + ["alert", *args]


def _start(args: list[str], cwd) -> subprocess.Popen:
    return subprocess.Popen(args, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, close_fds=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def show_sample(home) -> None:
    _start(command(str(home), "--sample"), home)


class Alerts:
    """Give it every blocked event; it returns at once and shows them from its own thread."""

    def __init__(self, home, enabled=lambda: True):
        self.home, self.enabled = Path(home), enabled
        self.file = self.home / WAITING
        self.file.unlink(missing_ok=True)  # left from an earlier run
        self._recent: dict[str, float] = {}
        self._queue: queue.Queue = queue.Queue()
        self._window: subprocess.Popen | None = None
        threading.Thread(target=self._work, name="ag-alerts", daemon=True).start()

    def __call__(self, ev: dict) -> None:
        now = time.monotonic()
        self._recent = {k: t for k, t in list(self._recent.items()) if now - t < SAME_SECONDS}
        what = str(ev.get("target") or "")
        if what in self._recent:
            return
        self._recent[what] = now
        self._queue.put(ev)

    def _work(self) -> None:
        while True:
            try:
                self._step()
            except Exception:  # an alert is extra: the block itself is already done and logged
                time.sleep(1)

    def _step(self) -> None:
        try:
            ev = self._queue.get(timeout=1 if self.file.exists() else None)
        except queue.Empty:
            ev = None
        if ev is not None and self.enabled():
            waiting = state.read_json(self.file)
            waiting = waiting if isinstance(waiting, list) else []
            state.write_json(self.file, (waiting + [describe(ev)])[-MOST:])
        if not self.file.exists():
            return
        code = 0 if self._window is None else self._window.poll()
        if code is None:
            return  # the open window takes it
        self._window = None
        if code == 0:
            self._window = _start(command(str(self.home)), self.home)
            return
        # The window cannot be shown on this PC: use a plain Windows notification.
        from .notify import toast
        last = (state.read_json(self.file) or [SAMPLE])[-1]
        self.file.unlink(missing_ok=True)
        toast("AgentGuard blocked %s" % last["who"], "%s: %s" % (last["title"], last["what"][:160]))


# ---------------------------------------------------------------------------
# the window (its own process)
# ---------------------------------------------------------------------------

BLUE, DARK_BLUE, PALE, INK, MUTED, RED = "#0b57d0", "#0846ab", "#eef4fe", "#10203a", "#53627a", "#b3261e"
SECONDS = 15
AWAY = 20  # nobody touched the PC for this long: the alert waits


def take(home) -> list[dict]:
    """The waiting alerts; each is handed out once."""
    source, mine = Path(home) / WAITING, Path(home) / (WAITING + ".shown")
    try:
        os.replace(source, mine)
        items = json.loads(mine.read_text(encoding="utf-8"))
        return [i for i in items if isinstance(i, dict)]
    except (OSError, ValueError, TypeError):
        return []


def _idle_seconds() -> float:
    import ctypes

    class Info(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint), ("time", ctypes.c_uint)]
    info = Info(ctypes.sizeof(Info), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0
    return ((ctypes.windll.kernel32.GetTickCount() - info.time) & 0xFFFFFFFF) / 1000


def _work_area(root) -> tuple[int, int]:
    """Right and bottom edge of the screen without the taskbar."""
    import ctypes
    import ctypes.wintypes as wt
    r = wt.RECT()
    if ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0):
        return r.right, r.bottom
    return root.winfo_screenwidth(), root.winfo_screenheight()


def run_window(home, items: list[dict] | None = None) -> int:
    sample = items is not None
    items = items if sample else take(home)
    if not items:
        return 0
    import ctypes
    import tkinter as tk
    import tkinter.font as tkfont
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text
    except (AttributeError, OSError):
        pass
    user32 = ctypes.windll.user32
    user32.LockSetForegroundWindow(1)  # Tk would take the keyboard away from where you are typing
    root = tk.Tk()
    root.withdraw()
    root.title("AgentGuard alert")
    root.overrideredirect(True)
    root.configure(bg="white")
    scale = root.winfo_fpixels("1i") / 96
    px = lambda n: int(round(n * scale))
    font = lambda size, bold=False: tkfont.Font(root, family="Segoe UI", size=-px(size), weight="bold" if bold else "normal")
    width = px(400)

    head = tk.Frame(root, bg=BLUE)
    head.pack(fill="x")
    size = min((28, 42, 56, 84), key=lambda n: abs(n - 28 * scale))
    shield = tk.PhotoImage(master=root, file=str(ASSETS / ("shield-%d.png" % size)))
    tk.Label(head, image=shield, bg=BLUE).pack(side="left", padx=(px(16), px(10)), pady=px(10))
    tk.Label(head, text="AgentGuard", bg=BLUE, fg="white", font=font(15, True)).pack(side="left")

    body = tk.Frame(root, bg="white")
    body.pack(fill="both", padx=px(18), pady=(px(14), px(16)))
    line = lambda size, fg, bold=False: tk.Label(body, bg="white", fg=fg, font=font(size, bold), anchor="w",
                                                 justify="left", wraplength=width - px(36))
    who, title = line(17, INK, True), line(14, RED, True)
    who.pack(fill="x")
    title.pack(fill="x", pady=(px(3), 0))
    mono = tkfont.Font(root, family="Consolas", size=-px(13))
    what = tk.Label(body, bg=PALE, fg=INK, font=mono, anchor="w", justify="left", wraplength=width - px(60),
                    padx=px(12), pady=px(9))
    what.pack(fill="x", pady=(px(11), px(9)))
    after = line(13, MUTED)
    after.pack(fill="x")
    foot = tk.Frame(body, bg="white")
    foot.pack(fill="x", pady=(px(14), 0))
    more = tk.Label(foot, bg="white", fg=MUTED, font=font(13))
    more.pack(side="left")

    def button(parent, text, action, bg, fg, over):
        b = tk.Button(parent, text=text, command=action, bg=bg, fg=fg, activebackground=over, activeforeground=fg,
                      relief="flat", bd=0, font=font(13, True), padx=px(16), pady=px(5), cursor="hand2")
        b.bind("<Enter>", lambda _e: b.configure(bg=over))
        b.bind("<Leave>", lambda _e: b.configure(bg=bg))
        return b

    def details():
        try:
            args = command()
            _start(args[:-1] + (["app"] if args[-2].endswith(".py") else []), home)
        finally:
            root.destroy()
    button(head, "\u2715", root.destroy, BLUE, "white", DARK_BLUE).pack(side="right", fill="y")
    button(foot, "OK", root.destroy, BLUE, "white", DARK_BLUE).pack(side="right")
    button(foot, "See details", details, PALE, BLUE, "#dbe8fd").pack(side="right", padx=(0, px(8)))

    seen: set[str] = set()
    left = [float(SECONDS)]

    def fit(text: str) -> str:
        """At most three lines, so the alert stays small."""
        text = " ".join(text.split())
        while len(text) > 4 and mono.measure(text) > (width - px(60)) * 2.6:
            text = text[:-4].rstrip("\u2026 ") + "\u2026"
        return text

    def show(new: list[dict]) -> None:
        new = [i for i in new if str(i.get("id")) not in seen]
        if not new:
            return
        seen.update(str(i.get("id")) for i in new)
        last = new[-1]
        who.configure(text="%s was blocked" % last.get("who", "An AI agent"))
        title.configure(text=str(last.get("title", "")))
        what.configure(text=fit(str(last.get("what") or "")))
        after.configure(text="It was ended just after it started." if last.get("started") else "It did not run.")
        more.configure(text="+ %d more blocked" % (len(seen) - 1) if len(seen) > 1 else "")
        left[0] = float(SECONDS)
        root.update_idletasks()
        right, bottom = _work_area(root)
        height = root.winfo_reqheight()
        root.geometry("%dx%d+%d+%d" % (width, height, right - width - px(16), bottom - height - px(16)))

    def tick() -> None:
        if not sample:
            show(take(home))
        x, y = root.winfo_pointerxy()
        inside = (root.winfo_rootx() <= x < root.winfo_rootx() + root.winfo_width()
                  and root.winfo_rooty() <= y < root.winfo_rooty() + root.winfo_height())
        if not inside and _idle_seconds() < AWAY:
            left[0] -= 0.4
        if left[0] <= 0:
            root.destroy()
        else:
            root.after(400, tick)

    show(items)
    hwnd = ctypes.c_void_p(int(root.wm_frame(), 16))
    # no taskbar button, and a click on the alert does not take the keyboard either
    user32.SetWindowLongW(hwnd, -20, user32.GetWindowLongW(hwnd, -20) | 0x08000000 | 0x80)
    root.deiconify()
    root.attributes("-topmost", True)
    root.update()
    user32.LockSetForegroundWindow(2)  # other programs may come to the front again
    round_corners = ctypes.c_int(2)
    try:
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(round_corners), 4)
    except (AttributeError, OSError):
        pass
    user32.MessageBeep(0x30)
    root.after(400, tick)
    root.mainloop()
    return 0


def main(argv: list[str]) -> int:
    if not argv or sys.platform != "win32":
        return 2
    return run_window(Path(argv[0]), [SAMPLE] if "--sample" in argv[1:] else None)
