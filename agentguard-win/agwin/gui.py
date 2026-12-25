"""Small tkinter desktop app for AgentGuard-W (stdlib only).  Run: ag gui"""
from __future__ import annotations

import tkinter as tk
import webbrowser

from . import guard, state
from .events import count_decisions, read_session_events


def run_gui(home=None) -> int:
    home = state.ensure_dirs(home or state.ag_home())
    root = tk.Tk()
    root.title("AgentGuard-W")
    root.geometry("920x600")

    top = tk.Frame(root)
    top.pack(fill="x", padx=12, pady=8)
    status = tk.Label(top, text="...", font=("Segoe UI", 13, "bold"))
    status.pack(anchor="w")
    counts = tk.Label(top, text="")
    counts.pack(anchor="w")
    btns = tk.Frame(root)
    btns.pack(fill="x", padx=12)

    log = tk.Text(root, height=24, bg="#0b1020", fg="#e6ecfa", insertbackground="white")
    log.pack(fill="both", expand=True, padx=12, pady=8)

    def pause():
        guard.set_paused(True, home)
        refresh()

    def resume():
        guard.set_paused(False, home)
        refresh()

    def open_dash():
        active = state.read_active(home)
        url = active.get("url") if active else ""
        if url:
            webbrowser.open(url)

    tk.Button(btns, text="Pause guard", command=pause).pack(side="left")
    tk.Button(btns, text="Resume guard", command=resume).pack(side="left", padx=6)
    tk.Button(btns, text="Open dashboard", command=open_dash).pack(side="left", padx=6)
    tk.Button(btns, text="Quit", command=root.destroy).pack(side="right")

    def refresh():
        actives = state.list_active(home)
        paused = guard.is_paused(home)
        word = "PAUSED" if paused else ("RUNNING" if actives else "IDLE")
        status.config(text="AgentGuard-W   status: %s   active sessions: %d" % (word, len(actives)))
        sid = state.latest_session(home)
        ev = read_session_events(home, sid) if sid else []
        c = count_decisions(ev)
        counts.config(text="blocked=%d  alerts=%d  allowed=%d  total=%d" % (
            c.get("blocked", 0), c.get("alert", 0), c.get("allowed", 0), c.get("total", 0)))
        log.delete("1.0", "end")
        for e in ev[-80:]:
            log.insert("end", "%s  %-8s %-9s %s\n" % (
                str(e.get("ts", ""))[11:19], e.get("decision", ""), e.get("type", ""),
                (e.get("target") or e.get("reason", ""))[:150]))

    def tick():
        refresh()
        root.after(1500, tick)

    refresh()
    root.after(1500, tick)
    root.mainloop()
    return 0

def run_webview(home=None) -> int:
    """Full web dashboard inside a native desktop window (pywebview / WebView2)."""
    import webview
    from .dashboard import DashboardServer
    home = state.ensure_dirs(home or state.ag_home())
    sid = state.latest_session(home)
    if not sid:
        print("no session yet - run an agent or `ag demo` first")
        return 1
    srv = DashboardServer(home, sid, state.DEFAULT_PORT).start()
    webview.create_window("AgentGuard-W dashboard", srv.view_url, width=1320, height=880)
    try:
        webview.start()
    finally:
        srv.stop()
    return 0
