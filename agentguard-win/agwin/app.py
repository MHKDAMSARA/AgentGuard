"""AgentGuard desktop application (pywebview window with a minimal local UI)."""
from __future__ import annotations

import os

from pathlib import Path

from . import guard, scanner, state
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
        log = os.environ.get("AG_APP_LOG")
        if log:
            try:
                with open(log, "a", encoding="utf-8") as f:
                    f.write("get_state %s\n" % sid)
            except OSError:
                pass
        return {"state": st, "paused": guard.is_paused(self.home)}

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
        _t, md = trust_mod.load_or_build(self.home, sid)
        return md


def run_app(home=None) -> int:
    import webview

    home = state.ensure_dirs(home or state.ag_home())
    html = (ASSETS / "app.html").read_text(encoding="utf-8")
    api = Api(home)
    webview.create_window("AgentGuard", html=html, js_api=api, width=1180, height=820,
                          min_size=(900, 620), background_color="#f5f4f0")
    webview.start()
    return 0
