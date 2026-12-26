"""Trust report: a plain-language summary of what the AI agent did and what to review.

Written to sessions/<sid>/trust.md and trust.json after every run/watch session.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import state
from .events import iso_now, read_session_events


def _clip(s, n: int = 200) -> str:
    s = "" if s is None else str(s).replace("\r", " ").replace("\n", " ")
    return s if len(s) <= n else s[: n - 2] + ".."


def build_trust(home, sid: str, meta: dict | None = None, events: list | None = None,
                report: dict | None = None) -> dict:
    home = Path(home)
    if meta is None:
        meta = state.read_json(state.session_file(home, sid)) or {}
    if events is None:
        events = read_session_events(home, sid)
    if report is None:
        report = state.read_json(state.session_dir(home, sid) / "report.json")

    blocked = [e for e in events if e.get("decision") == "blocked"]
    alerts = [e for e in events if e.get("decision") == "alert"]
    scope_alerts = [e for e in events if e.get("type") == "scope"]

    files = {"created": [], "modified": [], "deleted": []}
    for e in events:
        if e.get("type") == "file":
            r = str(e.get("reason", "")).lower()
            t = e.get("target", "")
            if "created" in r:
                files["created"].append(t)
            elif "modified" in r:
                files["modified"].append(t)
            elif "deleted" in r:
                files["deleted"].append(t)

    processes = [e.get("target", "") for e in events if e.get("type") == "process"]
    enforcement = [e for e in events if e.get("type") == "enforcement"]
    network = [e.get("target", "") for e in events if e.get("type") == "network"]
    findings = (report or {}).get("findings", []) or []
    by_sev = (report or {}).get("summary", {}).get("by_severity", {}) or {}

    if blocked or by_sev.get("critical", 0) or by_sev.get("high", 0):
        risk = "HIGH"
    elif alerts or findings:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    max_sev = "none"
    for s in ("critical", "high", "medium", "low", "info"):
        if by_sev.get(s, 0):
            max_sev = s
            break

    return {
        "session": sid, "task": meta.get("task") or "", "project": meta.get("project") or "",
        "started": meta.get("started"), "ended": meta.get("ended"),
        "exit_code": meta.get("exit_code"), "risk": risk,
        "scope": meta.get("scope") or [],
        "counts": {
            "blocked": len(blocked), "alerts": len(alerts),
            "scope_alerts": len(scope_alerts), "enforced": len(enforcement),
            "files_created": len(files["created"]), "files_modified": len(files["modified"]),
            "files_deleted": len(files["deleted"]), "processes": len(processes),
            "network": len(network), "findings": len(findings),
            "scan_max_severity": max_sev,
        },
        "blocked": [{"type": e.get("type"), "target": e.get("target", ""),
                     "reason": e.get("reason", "")} for e in blocked],
        "alerts": [{"type": e.get("type"), "target": e.get("target", ""),
                    "reason": e.get("reason", "")} for e in alerts],
        "scope_alerts": [{"target": e.get("target", ""), "reason": e.get("reason", "")}
                         for e in scope_alerts],
        "files": files,
        "processes": processes,
        "network": network,
        "findings": findings,
        "review_notes": (report or {}).get("review_notes", []) or [],
        "generated": iso_now(),
    }


def trust_markdown(t: dict) -> str:
    c = t.get("counts", {})
    lines = [
        "# Trust report - what did the AI agent do?",
        "",
        "- **Risk: %s**" % t.get("risk", "?"),
        "- Task: %s" % (t.get("task") or "(no task text given)"),
        "- Session: `%s`" % t.get("session", ""),
        "- Project: `%s`" % t.get("project", ""),
        "- Started: %s   Ended: %s   Exit code: %s" % (
            t.get("started"), t.get("ended"), t.get("exit_code")),
        "- Scope: %s" % (", ".join(t.get("scope") or []) or "-"),
        "",
        "## Activity",
        "",
        "- Blocked actions: **%s**" % c.get("blocked", 0),
        "- Alerts: %s (scope alerts: %s)" % (c.get("alerts", 0), c.get("scope_alerts", 0)),
        "- Files created %s | modified %s | deleted %s" % (
            c.get("files_created", 0), c.get("files_modified", 0), c.get("files_deleted", 0)),
        "- Child processes observed: %s | network connections: %s" % (
            c.get("processes", 0), c.get("network", 0)),
        "- Security scan findings: %s (max severity: %s)" % (
            c.get("findings", 0), c.get("scan_max_severity", "none")),
        "",
    ]
    if t.get("blocked"):
        lines.append("## Blocked (stopped)")
        lines.append("")
        for b in t["blocked"]:
            lines.append("- `%s`" % _clip(b["target"], 150))
            lines.append("  - %s" % _clip(b["reason"], 220))
        lines.append("")
    if t.get("alerts"):
        lines.append("## Alerts for you to review")
        lines.append("")
        for a in t["alerts"][:40]:
            lines.append("- [%s] `%s`" % (a.get("type", ""), _clip(a["target"], 140)))
            lines.append("  - %s" % _clip(a["reason"], 220))
        if len(t["alerts"]) > 40:
            lines.append("- (+%d more alerts - see events.jsonl)" % (len(t["alerts"]) - 40))
        lines.append("")
    if t.get("scope_alerts"):
        lines.append("## Out-of-scope access alerts")
        lines.append("")
        for a in t["scope_alerts"]:
            lines.append("- `%s`" % _clip(a["target"], 150))
            lines.append("  - %s" % _clip(a["reason"], 220))
        lines.append("")
    f = t.get("files", {})
    if any(f.get(k) for k in ("created", "modified", "deleted")):
        lines.append("## Files touched")
        lines.append("")
        for k in ("created", "modified", "deleted"):
            for rel in (f.get(k) or [])[:60]:
                lines.append("- %s: `%s`" % (k, rel))
            if len(f.get(k) or []) > 60:
                lines.append("- (+%d more %s)" % (len(f.get(k)) - 60, k))
        lines.append("")
    if t.get("findings"):
        lines.append("## Security review of the generated code")
        lines.append("")
        for x in t["findings"][:60]:
            loc = x.get("file", "") + ((":" + str(x["line"])) if x.get("line") else "")
            lines.append("- **[%s]** `%s` - %s - `%s`" % (
                str(x.get("severity", "")).upper(), x.get("rule", ""),
                x.get("message", ""), loc))
        if len(t["findings"]) > 60:
            lines.append("- (+%d more - see report.md)" % (len(t["findings"]) - 60))
        lines.append("")
    if t.get("review_notes"):
        lines.append("## Review notes")
        lines.append("")
        for n in t["review_notes"]:
            lines.append("- " + n)
        lines.append("")
    if t.get("network"):
        lines.append("## Network connections observed")
        lines.append("")
        for x in t["network"][:40]:
            lines.append("- `%s`" % x)
        if len(t["network"]) > 40:
            lines.append("- (+%d more connections - see events.jsonl)" % (len(t["network"]) - 40))
        lines.append("")
    lines.append("_Heuristic report - review the findings by hand before hosting or shipping._")
    lines.append("")
    return "\n".join(lines)


def write_trust(home, sid: str, meta=None, events=None, report=None) -> dict:
    home = Path(home)
    t = build_trust(home, sid, meta, events, report)
    sdir = state.session_dir(home, sid)
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "trust.json").write_text(json.dumps(t, ensure_ascii=False, indent=2), encoding="utf-8")
    md = trust_markdown(t)
    (sdir / "trust.md").write_text(md, encoding="utf-8")
    # also keep a copy of the task text in meta
    return t


def load_or_build(home, sid: str) -> tuple[dict, str]:
    home = Path(home)
    sdir = state.session_dir(home, sid)
    jp = sdir / "trust.json"
    if jp.exists():
        try:
            t = json.loads(jp.read_text(encoding="utf-8"))
            md = sdir / "trust.md"
            return t, (md.read_text(encoding="utf-8") if md.exists() else trust_markdown(t))
        except (OSError, ValueError):
            pass
    t = write_trust(home, sid)
    return t, trust_markdown(t)
