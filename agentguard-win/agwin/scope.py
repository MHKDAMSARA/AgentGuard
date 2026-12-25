"""Scope guard: alert when a command references paths outside the declared scope.

The default scope is the project folder. `ag run --scope DIR` adds directories
the task is allowed to touch. Paths inside system / tool / temp locations are
ignored (running tools is not "out of scope"). Scope hits are ALERTS, not blocks.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

_QUOTED_ABS = re.compile(r'"([A-Za-z]:\\[^"]+)"')
_ABS = re.compile(r"(?i)(?<![\w\"/])([A-Za-z]:\\[^\s\"'<>|;]+)")
_REL_DOT = re.compile(r"""(?i)(?:^|[\s"'(=])((?:\.\.?[\\/])[^\s"'<>|;]+)""")
_SAFE_ENVS = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")


def _norm(path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def _safe_prefixes(home=None) -> list[str]:
    out: list[str] = []
    for env in _SAFE_ENVS:
        v = os.environ.get(env)
        if v:
            out.append(v)
    out += [sys.prefix, sys.base_prefix, str(Path(sys.executable).parent),
            tempfile.gettempdir()]
    for part in (os.environ.get("PATH") or "").split(os.pathsep):
        part = part.strip().strip('"')
        if part:
            out.append(part)
    if home:
        out.append(str(home))
    norm = []
    for p in out:
        try:
            norm.append(_norm(os.path.abspath(p)))
        except Exception:
            continue
    return norm


def extract_paths(cmd: str) -> list[str]:
    """Candidate path strings from a command line (absolute, or starting with ./ ..\\)."""
    found: list[str] = []
    if not cmd:
        return found
    for m in _QUOTED_ABS.finditer(cmd):
        found.append(m.group(1).strip())
    for m in _ABS.finditer(cmd):
        s = m.group(1).rstrip('.,);')
        if s not in found:
            found.append(s)
    for m in _REL_DOT.finditer(cmd):
        s = m.group(1).rstrip('.,);')
        if s not in found:
            found.append(s)
    return found


def _under(norm_path: str, prefixes: list[str]) -> bool:
    for pref in prefixes:
        if norm_path == pref or norm_path.startswith(pref + os.sep):
            return True
    return False


def scope_findings(cmd: str, project, scope_roots, home=None) -> list[dict]:
    """Return alert findings for paths referenced by cmd that are outside the scope."""
    try:
        proj = Path(project).resolve()
    except Exception:
        return []
    roots = []
    for s in scope_roots or []:
        try:
            roots.append(_norm(Path(s).resolve()))
        except Exception:
            continue
    if not roots:
        roots = [_norm(proj)]
    safe = _safe_prefixes(home)
    outside: list[str] = []
    for raw in extract_paths(cmd):
        s = raw.strip().strip('"\'')
        if not s:
            continue
        try:
            p = Path(s)
            if not p.is_absolute():
                p = proj / p
            ap = os.path.abspath(str(p))
        except Exception:
            continue
        np = _norm(ap)
        if _under(np, roots) or _under(np, safe):
            continue
        if raw not in outside:
            outside.append(raw)
    if not outside:
        return []
    shown = ", ".join(outside[:4])
    if len(outside) > 4:
        shown += " (+%d more)" % (len(outside) - 4)
    return [{
        "rule": "out_of_scope", "severity": "medium", "decision": "alert",
        "message": "References path(s) outside the declared scope: " + shown,
    }]
