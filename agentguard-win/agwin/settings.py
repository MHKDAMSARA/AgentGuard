"""App settings (AG_HOME/settings.json) and the check for a newer version."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from . import state

DEFAULTS = {"hooks_off": [], "notify": True, "update_check": True}
RELEASES_PAGE = "https://github.com/MHKDAMSARA/AgentGuard/releases/latest"
_LATEST = "https://api.github.com/repos/MHKDAMSARA/AgentGuard/releases/latest"
DAY = 86400


def load(home) -> dict:
    raw = state.read_json(Path(home) / "settings.json")
    raw = raw if isinstance(raw, dict) else {}
    out = {k: raw.get(k, v) if isinstance(raw.get(k, v), type(v)) else v for k, v in DEFAULTS.items()}
    out["hooks_off"] = [str(x) for x in out["hooks_off"]]
    return out


def save(home, **changes) -> dict:
    new = dict(load(home), **{k: v for k, v in changes.items() if k in DEFAULTS})
    state.write_json(Path(home) / "settings.json", new)
    return new


def _number(version: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", version)[:3])


def _fetch_latest(timeout: float = 8) -> str:
    import urllib.request
    req = urllib.request.Request(_LATEST, headers={"User-Agent": "AgentGuard", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return str(json.loads(res.read(1_000_000).decode("utf-8")).get("tag_name") or "")


def newer_version(home, fetch: bool = False) -> str:
    """The newest published version when it is newer than this one, else ''.

    Only asks GitHub when fetch is set and the last answer is a day old.
    """
    path = Path(home) / "update.json"
    known = state.read_json(path)
    known = known if isinstance(known, dict) else {}
    if fetch and time.time() - float(known.get("checked") or 0) > DAY:
        known = {"checked": time.time(), "latest": known.get("latest", "")}
        try:
            known["latest"] = _fetch_latest()
        except Exception:
            pass  # offline, or nothing published yet: try again tomorrow
        state.write_json(path, known)
    latest = str(known.get("latest") or "")
    return latest.lstrip("v") if _number(latest) > _number(state.VERSION) else ""
