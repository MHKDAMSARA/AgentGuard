"""Gate: evaluate an agent tool call against policy and write the audit event."""
from __future__ import annotations

from pathlib import Path

from . import reviews, rules
from .events import EventLog


def evaluate(payload: dict, policy: dict, project: Path | str | None = None):
    """Return (tool, target_text, Verdict) for a gate request payload.

    Accepted payloads:
      {"tool": "bash", "command": "..."}       (or just {"command": "..."})
      {"tool": "read"|"write"|"edit"|..., "path": "..."}
      {"tool": "webfetch", "url": "..."}
    """
    if not isinstance(payload, dict):
        payload = {}
    tool = str(payload.get("tool") or "").strip().lower()
    if payload.get("command") is not None and (tool in ("", "bash", "shell", "command")):
        cmd = str(payload.get("command") or "")
        return "bash", cmd, rules.check_command(cmd, policy)
    if payload.get("url") is not None:
        url = str(payload.get("url") or "")
        return "webfetch", url, rules.check_url(url, policy)
    path = payload.get("path")
    if path is None:
        path = payload.get("filePath")
    if path is not None:
        tool = tool or "read"
        if payload.get("own_area") is True:  # the agent account's own temp / notes folder
            policy = dict(policy or {}, allow_write_outside_project=True)
        return tool, "%s %s" % (tool, path), rules.check_path(str(path), tool, project, policy)
    return tool or "unknown", "", rules.Verdict("allow", [], "no check for this tool")


def gate_request(payload: dict, log: EventLog, policy: dict, project: Path | str | None = None,
                 can_ask: bool = False) -> dict:
    """Evaluate + log + return the JSON verdict the caller (plugin/hook) uses."""
    tool, target, verdict = evaluate(payload, policy, project)
    if tool == "bash":
        verdict = rules.with_scripts(verdict, target, payload.get("cwd") or project)
        verdict.findings = rules._apply_ignores(verdict.findings, policy)
        if not can_ask:
            # Nobody to ask: note it, and leave the script's own commands to the process watcher.
            verdict.findings = [dict(f, decision="alert") if f.get("script") else f for f in verdict.findings]
        scripts, verdict = verdict.scripts, rules._verdict(verdict.findings)
        verdict.scripts = scripts
    checked, verdict = verdict, rules.apply_allowed(target, verdict, policy)
    by_user = checked is not verdict
    allowed = verdict.decision != "block"
    # Often legitimate in everyday work, so the user decides instead of a flat no.
    soft = {"write_outside_project"} | ({"network_egress"} if tool == "webfetch" else set())
    ask = can_ask and not allowed and all(
        f["rule"] in soft or f.get("soft") for f in verdict.findings if f["decision"] == "block")
    if tool == "bash" and (allowed or ask):
        reviews.add(target, by_user)
    option = None if allowed else rules.allow_option(target, verdict)
    log.emit(
        "command",
        target=target,
        decision="alert" if ask else verdict.decision_word,
        reason=("ASKED USER - " if ask else "BLOCKED - " if not allowed else "") + verdict.summary,
        tool=tool,
        rules=[f["rule"] for f in verdict.findings],
        source="gate",
        **({"allow": option} if option else {}),
        **{k: str(payload[k])[:100] for k in ("agent", "via") if payload.get(k)},
    )
    return {
        "decision": "ask" if ask else "allow" if allowed else "block",
        "severity": verdict.severity,
        "summary": verdict.summary,
        "findings": verdict.findings,
        "session": log.session,
    }
