"""Optional Semgrep adapter for the deep scan.

If semgrep is on PATH: run it with the given config (default AG_SEMGREP_CONFIG
or 'auto') and turn its JSON results into our findings.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from . import tools

_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def available() -> bool:
    return tools.find("semgrep") is not None


def run_semgrep(project, timeout: int = 120) -> list[dict]:
    exe = tools.find("semgrep", avoid=project)
    if not exe:
        return []
    project = Path(project).resolve()
    cfg = os.environ.get("AG_SEMGREP_CONFIG", "auto")
    try:
        r = subprocess.run(
            [exe, "--json", "--quiet", "--config", cfg, str(project)],
            capture_output=True, text=True, timeout=timeout, cwd=str(project),
            env=tools.child_env(),
        )
        data = json.loads(r.stdout or "{}")
    except Exception:
        return []
    out: list[dict] = []
    for res in data.get("results", []) or []:
        try:
            rel = Path(res.get("path", "")).resolve().relative_to(project).as_posix()
        except Exception:
            rel = str(res.get("path", ""))
        extra = res.get("extra") or {}
        sev = _SEV.get(str(extra.get("severity", "WARNING")).upper(), "medium")
        line = int((res.get("start") or {}).get("line") or 0)
        msg = str(extra.get("message", "Semgrep rule matched"))[:200].replace("\n", " ")
        out.append({"rule": "semgrep:" + str(res.get("check_id", "rule"))[:60],
                    "severity": sev, "file": rel, "line": line,
                    "message": msg, "excerpt": ""})
    return out
