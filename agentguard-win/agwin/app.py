"""AgentGuard desktop application (pywebview window with a minimal local UI)."""
from __future__ import annotations

import json
import os
import sys

from pathlib import Path

from . import alerts, claude_hook, guard, hooks, policy, scanner, settings, state
from .dashboard import build_state
from .events import read_session_events, iso_now

ASSETS = Path(__file__).resolve().parent / "assets"


class Api:
    """Methods exposed to the app window as window.pywebview.api.<name>(...)."""

    def __init__(self, home=None):
        self.home = state.ensure_dirs(home or state.ag_home())

    def _sid(self):
        actives = state.list_active(self.home)
        if actives:
            return max(actives, key=lambda a: str(a.get("started", ""))).get("session")
        return state.latest_session(self.home)

    def get_state(self):
        sid = self._sid()
        st = build_state(self.home, sid)
        st.pop("report", None)  # can be large, and the window asks every 1.5 seconds
        st["events"] = [{k: v for k, v in e.items() if k != "prev"} for e in st["events"][-300:]]
        log = os.environ.get("AG_APP_LOG")
        if log:
            try:
                with open(log, "a", encoding="utf-8") as f:
                    f.write("get_state %s\n" % sid)
            except OSError:
                pass
        return {"state": st, "paused": guard.is_paused(self.home),
                "allowed": self._allowed(), "guard": self._guard_running(), "version": state.VERSION,
                "update": settings.newer_version(self.home)}

    def get_settings(self):
        """What the Settings page shows."""
        cfg = settings.load(self.home)
        try:
            pol, _src = policy.load_policy(None, self.home)
            error = ""
        except policy.PolicyError as exc:
            pol, error = policy.default_policy(), str(exc)
        agents = [{"id": "claude", "title": "Claude Code", "on": claude_hook.device_hook_set(), "note": ""}]
        agents += [{"id": a, "title": info["title"], "on": hooks.installed(a), "note": info.get("note", "")}
                   for a, info in hooks.AGENTS.items() if hooks.present(a) or hooks.installed(a)]
        return {"agents": agents, "folders": pol["protected_folders"], "error": error,
                "outside": pol["allow_write_outside_project"], "notify": cfg["notify"],
                "update_check": cfg["update_check"]}

    def set_agent(self, agent, on):
        try:
            if agent == "claude":
                claude_hook.set_device_hook(claude_hook.program() if on else None, self.home)
            elif agent in hooks.AGENTS:
                off = [a for a in settings.load(self.home)["hooks_off"] if a != agent]
                settings.save(self.home, hooks_off=off if on else off + [agent])
                hooks.set_hook(agent, bool(on))
            return {"ok": True}
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}

    def set_option(self, name, on):
        try:
            if name == "outside":
                policy.change(self.home, allow_write_outside_project=bool(on))
            elif name in ("notify", "update_check"):
                settings.save(self.home, **{name: bool(on)})
            return {"ok": True}
        except (OSError, ValueError, policy.PolicyError) as exc:
            return {"ok": False, "error": str(exc)}

    def test_alert(self):
        try:
            alerts.show_sample(self.home)
            return {"ok": True}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}

    def add_website(self, host):
        host = str(host).strip().lower()
        host = host.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        return self._change(hosts=[host]) if host else {"ok": False, "error": "Type a website name first."}

    def add_folder(self):
        import webview
        window = webview.windows[0]
        picked = window.create_file_dialog(getattr(getattr(webview, "FileDialog", None), "FOLDER", 20))
        return self._folders(add=str(picked[0])) if picked else {"ok": True}

    def remove_folder(self, folder):
        return self._folders(remove=folder)

    def _folders(self, add=None, remove=None):
        try:
            now = [f for f in policy.load_policy(None, self.home)[0]["protected_folders"] if f != remove]
            if add and len([p for p in Path(add).parts]) < 2:
                return {"ok": False, "error": "Choose a folder, not a whole drive."}
            policy.change(self.home, protected_folders=now + ([add] if add and add not in now else []))
            return {"ok": True}
        except (OSError, ValueError, policy.PolicyError) as exc:
            return {"ok": False, "error": str(exc)}

    def open_download(self):
        import webbrowser
        return webbrowser.open(settings.RELEASES_PAGE)

    def _guard_running(self):
        return any(state.pid_alive(int(a.get("pid") or 0)) and
                   (state.read_json(state.session_file(self.home, a.get("session"))) or {}).get("mode") == "guard"
                   for a in state.list_active(self.home))

    # The Allow button lives only here, in the window. The local web page has no such call,
    # because an agent could send it too.
    def _allowed(self):
        try:
            pol, _src = policy.load_policy(None, self.home)
        except policy.PolicyError:
            return []
        return ([{"id": h, "text": h} for h in pol["extra_allow_hosts"]]
                + [{"id": x["id"], "text": str(x.get("text", ""))} for x in pol["allow_exact"]])

    def allow(self, action_id):
        """Allow a blocked action from the current session's log."""
        for ev in reversed(read_session_events(self.home, self._sid())):
            option = (ev.get("detail") or {}).get("allow") or {}
            if option.get("id") == action_id:
                if option.get("hosts"):
                    return self._change(hosts=option["hosts"])
                return self._change(exact={"id": action_id, "text": ev.get("target", "")})
        return {"ok": False, "error": "That action is no longer in the log."}

    def remove_allowed(self, item_id):
        return self._change(remove=item_id)

    def _change(self, **change):
        try:
            policy.allow(self.home, **change)
            return {"ok": True}
        except (OSError, ValueError, policy.PolicyError) as exc:
            return {"ok": False, "error": str(exc)}

    def start(self):
        """Start the guard again when it is not running."""
        guard.set_paused(False, self.home)
        if not self._guard_running():
            guard.start_guard_detached()
        return True

    def pause(self):
        guard.set_paused(True, self.home)
        return True

    def resume(self):
        guard.set_paused(False, self.home)
        return True

    def scan_now(self):
        # pick the newest session that actually has a project folder
        # (guard-only sessions have project=None)
        target = None
        for sid in state.list_sessions(self.home):
            meta = state.read_json(state.session_file(self.home, sid)) or {}
            p = meta.get("project")
            if p and Path(p).exists():
                target = (sid, meta, p)
                break
        if not target:
            return {"ok": False, "error": "no project session found"}
        sid, meta, project = target
        try:
            rep = scanner.scan_project(project, state.snapshot_dir(self.home, sid), sid, deep=False)
            scanner.write_report(rep, state.session_dir(self.home, sid))
            return {"ok": True, "session": sid, "findings": rep["summary"]["findings"],
                    "files": rep["summary"]["files_scanned"]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def trust_report(self):
        from . import trust as trust_mod
        sid = self._sid()
        if not sid:
            return ""
        meta = state.read_json(state.session_file(self.home, sid)) or {}
        if meta.get("status") == "running":  # a stored report would be out of date
            return trust_mod.trust_markdown(trust_mod.build_trust(self.home, sid, meta))
        _t, md = trust_mod.load_or_build(self.home, sid)
        return md


def _dark_mode() -> bool:
    """Windows setting for apps; the page itself follows it too."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except (ImportError, OSError):
        return False


def page() -> str:
    """The window's HTML with the rule names filled in."""
    html = (ASSETS / "app.html").read_text(encoding="utf-8")
    return html.replace("const RULES = {};", "const RULES = %s;" % json.dumps(alerts.RULES), 1)


def _show_open_window() -> bool:
    """Bring the window to the front when the app is open already."""
    if not getattr(sys, "frozen", False):
        return False
    import ctypes
    import ctypes.wintypes as wt
    from . import winproc
    user32 = ctypes.WinDLL("user32")
    user32.FindWindowExW.restype = wt.HWND
    hwnd = None
    while True:
        hwnd = user32.FindWindowExW(None, wt.HWND(hwnd), None, "AgentGuard")
        if not hwnd:
            return False
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(wt.HWND(hwnd), ctypes.byref(pid))
        if user32.IsWindowVisible(wt.HWND(hwnd)) and \
                os.path.normcase(winproc.image_path(pid.value)) == os.path.normcase(sys.executable):
            if user32.IsIconic(wt.HWND(hwnd)):
                user32.ShowWindow(wt.HWND(hwnd), 9)  # restore
            user32.SetForegroundWindow(wt.HWND(hwnd))
            return True


def run_app(home=None) -> int:
    if _show_open_window():
        return 0
    import webview

    home = state.ensure_dirs(home or state.ag_home())
    html = page()
    api = Api(home)
    webview.create_window("AgentGuard", html=html, js_api=api, width=1180, height=820,
                          min_size=(900, 620), background_color="#0b1424" if _dark_mode() else "#f1f6fe")
    webview.start()
    return 0
