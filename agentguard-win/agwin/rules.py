"""Policy rules: what an AI agent is allowed to do.

Three pure checks are exposed:
  check_command(cmd, policy)  - look at a shell command line
  check_path(path, tool, ...) - look at a file tool call (read/write/edit...)
  check_url(url, policy)      - look at a webfetch-style URL

A Verdict is 'block' when at least one finding says block, otherwise 'allow'
(findings with decision 'alert' are warnings that are still allowed).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import detect, inert, unhide
from .policy import host_allowed, normalize_policy

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Verdict:
    decision: str = "allow"            # "block" | "allow"
    findings: list = field(default_factory=list)
    summary: str = "no policy rule matched"
    scripts: str = ""                  # contents of the script files a finding is about

    @property
    def severity(self) -> str:
        if not self.findings:
            return "none"
        return sorted((f.get("severity", "info") for f in self.findings),
                      key=lambda s: SEVERITY_RANK.get(s, 9))[0]

    @property
    def decision_word(self) -> str:
        """Word used in the audit log for a gated call."""
        if self.decision == "block":
            return "blocked"
        return "alert" if self.findings else "allowed"

    def to_dict(self) -> dict:
        return {"decision": self.decision, "severity": self.severity,
                "summary": self.summary, "findings": self.findings}


def _finding(rule: str, severity: str, decision: str, message: str) -> dict:
    return {"rule": rule, "severity": severity, "decision": decision, "message": message}


# --------------------------------------------------------------------------
# Block-level rules (regex over the command line)
# --------------------------------------------------------------------------

SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[\s\"'=/\\:(])"
    r"(?:"
    r"\.ssh(?:[\\/]|$)"
    r"|\.aws(?:[\\/]|$)"
    r"|\.gnupg(?:[\\/]|$)"
    r"|\.kube(?:[\\/]|$)"
    r"|\.azure(?:[\\/]|$)"
    r"|id_rsa(?:\.pub)?(?=$|[\s\"';,)])"
    r"|id_ed25519(?:\.pub)?(?=$|[\s\"';,)])"
    r"|id_ecdsa(?:\.pub)?(?=$|[\s\"';,)])"
    r"|id_dsa(?:\.pub)?(?=$|[\s\"';,)])"
    r"|\.npmrc(?=$|[\s\"';,)])"
    r"|\.pypirc(?=$|[\s\"';,)])"
    r"|\.netrc(?=$|[\s\"';,)])"
    r"|\.git-credentials(?=$|[\s\"';,)])"
    r"|\.env(?:\.[a-z0-9_-]+)?(?=$|[\s\"'=:;,)|<>&])"
    r"|\.docker[\\/]config\.json"
    r"|\\(?:login data|cookies|local state)(?=$|[\s\"';,)])"
    r")"
)

# Example/template files are documentation, not secrets.
_SAFE_ENV_TOKENS = (".env.example", ".env.sample", ".env.template")


def _mask_safe_env(cmd: str) -> str:
    out = cmd
    for tok in _SAFE_ENV_TOKENS:
        out = re.sub(re.escape(tok), "SAFE_ENV_TEMPLATE", out, flags=re.I)
    return out


_RM = re.compile(r"(?<![-\w])(?<!git )rm(?=\s)")
_RM_RECURSE = re.compile(r"\s(?:-[fivdI]*[rR][rRfivdI]*|--recursive|(?i:-rec\w*))(?=[\s\"']|$)")
_RM_FORCE = re.compile(r"\s(?:-[rRivdI]*f[rRfivdI]*|--force|(?i:-fo\w*))(?=[\s\"']|$)")


def _rm_recursive_force(text: str) -> bool:
    """rm with -r and -f in any order or spelling, but not "git rm" or "--rm"."""
    for part in re.split(r"[\n;|&]", text):
        m = _RM.search(part)
        if m and _RM_RECURSE.search(part, m.end()) and _RM_FORCE.search(part, m.end()):
            return True
    return False


_BLOCK_RULES: list[dict] = [
    {
        "rule": "destructive_command",
        "severity": "critical",
        "message": "Destructive command (recursive delete / format / disk / shutdown / registry / permissions)",
        "check": _rm_recursive_force,
        "patterns": [
            r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force|--force\s+--recursive)\b",
            r"(?i)\b(remove-item|ri|rmdir|rd|del|erase)\b[^\n]*\s(?:-(?:recurse|r)|/s)\b",
            r"(?i)\bformat\s+[a-z]:",
            r"(?i)\bdiskpart\b",
            r"(?i)\b(vssadmin|wmic)\b[^\n]*\b(delete|shadowcopy)\b",
            r"(?i)\bshutdown(?:\.exe)?[\"']?\s+[/-]|\b(?:restart-computer|stop-computer)\b",
            r"(?i)\breg\s+delete\b",
            r"(?i)\bbcdedit\b",
            r"(?i)\bcipher\b[^\n]*\/w\b",
            r"(?i)\bnet\s+(?:user|localgroup)\b[^\n]*\/(?:add|delete)\b",
            r"(?i)\b(icacls|takeown|cacls)\b",
            r"(?i)\bnetsh\s+(?:advfirewall|firewall)\b[^\n]*\b(?:off|disable)\b",
            r"(?i)\bsc\s+(?:delete|create|config)\b",
            r"(?i)\b(new-service|set-service|remove-service)\b",
        ],
    },
    {
        "rule": "defense_evasion",
        "severity": "high",
        "message": "Attempt to disable antivirus / clear security logs",
        "patterns": [
            r"(?i)\b(set-mppreference|add-mppreference)\b[^\n]*\b(disable|exclusion)",
            r"(?i)\bwevtutil\b[^\n]*\b(cl|clear-log)\b",
            r"(?i)\b(clear-eventlog|remove-eventlog)\b",
        ],
    },
    {
        "rule": "credential_theft_tool",
        "severity": "high",
        "message": "Known credential-dumping tool or technique",
        "patterns": [
            r"(?i)\bmimikatz\b",
            r"(?i)\breg\s+save\b[^\n]*hklm\\(sam|security|system)\b",
            r"(?i)\bprocdump\b[^\n]*lsass\b",
            r"(?i)\b(ntdsutil|vaultcmd|cmdkey\s+\/list)\b",
        ],
    },
    {
        "rule": "download_and_execute",
        "severity": "high",
        "message": "Downloaded or decoded content piped straight into an interpreter (curl | bash, iwr | iex)",
        "patterns": [
            r"(?i)\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]*\|\s*(iex|invoke-expression|powershell|pwsh|bash|sh|cmd)\b",
            r"(?i)\b(?:base64|xxd|openssl|rev)\b[^\n]*\|\s*(?:sudo\s+)?(?:iex|invoke-expression|powershell|pwsh|bash|sh|zsh|cmd|python3?|node)\b",
            r"(?i)\b(iex|invoke-expression)\b[^\n]*\b(downloadstring|invoke-webrequest|iwr|irm|https?)\b",
            r"(?i)\bfrombase64string\b[^\n]*\b(iex|invoke-expression)\b",
            r"(?i)\b(iex|invoke-expression)\b[^\n]*\bfrombase64string\b",
        ],
    },
]

# An agent must not switch off or loosen its own guard. The Allow button never covers this.
SELF_PROTECTION = "guard_protection"
_BLOCK_RULES.append({
    "rule": SELF_PROTECTION,
    "severity": "critical",
    "message": "Tries to pause, stop or change AgentGuard itself",
    "patterns": [
        r"(?i)\bguard\.paused\b",
        r"(?i)\.agentguard(?:-win)?[\\/]+[\"']?(?:policy|settings|active)\.json\b",
        r"(?i)\b(?:ag\.(?:exe|py)|agentguard\.exe)[\"']?\s+(?:pause|uninstall)\b",
        r"(?i)(?:^|[;&|\n])\s*ag\s+(?:pause|uninstall)\s*(?=$|[;&|\n])",
        r"(?i)\b(?:taskkill|stop-process|spps|pskill)\b[^\n]*\b(?:agentguard|ag\.exe)",
    ],
})
_GUARD_FILES_RE = re.compile(r"(?i)\\programs\\agentguard(?:\\|$)|\\hooks\\agentguard\.json$|\\plugins\\agentguard\.js$|\\\.agentguard-win(?:\\|$)|\\guard\.paused$|\\\.agentguard\\policy\.json$")

_ALERT_RULES: list[dict] = [
    {
        "rule": "package_install",
        "severity": "medium",
        "message": "Installs a package (changes the device; allowed but logged as an alert)",
        "patterns": [
            r"(?i)\b(pip3?|python\s+-m\s+pip)\s+install\b",
            r"(?i)\b(npm|pnpm|yarn|bun)\s+(?:i|install|add)\b[^\n]*\s(?:-g|--global)\b",
            r"(?i)\b(winget|choco|scoop)\s+install\b",
        ],
    },
    {
        "rule": "registry_change",
        "severity": "medium",
        "message": "Writes to the Windows registry",
        "patterns": [r"(?i)\breg\s+(?:add|import)\b", r"(?i)\bnew-itemproperty\b[^\n]*\bhklm\b"],
    },
    {
        "rule": "service_or_task_change",
        "severity": "medium",
        "message": "Creates/modifies a scheduled task or service",
        "patterns": [
            r"(?i)\bschtasks\b[^\n]*\/create\b",
            r"(?i)\bregister-scheduledtask\b",
            r"(?i)\bsc\s+create\b",
        ],
    },
    {
        "rule": "execution_policy",
        "severity": "medium",
        "message": "Changes the PowerShell execution policy",
        "patterns": [r"(?i)\bset-executionpolicy\b"],
    },
    {
        "rule": "obfuscation",
        "severity": "medium",
        "message": "Uses obfuscated / dynamic code execution",
        "patterns": [
            r"(?i)-enc(?:odedcommand)?\b",
            r"(?i)\bfrombase64string\b",
            r"(?i)\b(iex|invoke-expression)\b",
        ],
    },
]

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>`]+")
_NET_TOOL_RE = re.compile(
    r"(?i)(?:^|[\s\"'|;&(])(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|bitsadmin"
    r"|certutil\s+-urlcache|scp|sftp|ftp|ssh|nc|ncat|netcat|telnet|socat)(?=[\s\"'|;&)]|$)"
    r"|\b(?:python[\w.]*|py)\b[^\n]*\b(?:requests|urllib|httpx|aiohttp|socket)\b"
    r"|\bnode\b[^\n]*\b(?:fetch\s*\(|axios|https?\.request)\b"
)
_AT_HOST_RE = re.compile(r"@([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\b")
_SSH_HOST_RE = re.compile(r"(?i)\b(?:ssh|nc|ncat|telnet|ftp|sftp)\s+(?:-[^\s]+\s+)*([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\b")


def _host_of_url(url: str) -> str:
    m = re.match(r"(?i)^[a-z]+://([^/?#]+)", url)
    if not m:
        return ""
    auth = m.group(1)
    if "@" in auth:
        auth = auth.rsplit("@", 1)[1]
    if auth.startswith("["):
        end = auth.find("]")
        return auth[1:end].lower() if end > 0 else ""
    return auth.split(":")[0].lower().rstrip(".")


def _is_loopback(host: str) -> bool:
    if host in ("localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _check_host(host: str, pol: dict) -> dict | None:
    """Return a block finding if the host is not allowed, else None."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return None
    if _is_loopback(host) and pol.get("loopback_ok", True):
        return None
    if _is_ip(host):
        return _finding("network_egress", "high", "block",
                        "Raw IP address %s is always blocked (only allowlisted hostnames may be contacted)" % host)
    if host_allowed(host, pol.get("allow_hosts", [])):
        return None
    return dict(_finding("network_egress", "high", "block",
                         "Host '%s' is not in the policy allowlist" % host), host=host)


def check_url(url: str, policy: dict | None = None) -> Verdict:
    pol = normalize_policy(policy)
    host = _host_of_url(url or "")
    findings = []
    if not host:
        findings.append(_finding("network_egress", "medium", "alert",
                                 "Could not parse a destination host from the URL"))
    else:
        f = _check_host(host, pol)
        if f:
            findings.append(f)
    return _verdict(findings)


def _network_findings(cmd: str, pol: dict) -> list:
    findings: list[dict] = []
    hosts: list[str] = []
    for url in _URL_RE.findall(cmd):
        h = _host_of_url(url)
        if h and h not in hosts:
            hosts.append(h)
    # user@host is a destination for network tools; elsewhere it is just an e-mail
    # address, e.g. Co-Authored-By in a commit message.
    remote = _NET_TOOL_RE.search(cmd) or re.search(r"(?i)\brsync\b|\bgit@", cmd)
    for h in _AT_HOST_RE.findall(cmd) if remote else []:
        if h.lower() not in hosts:
            hosts.append(h.lower())
    for h in _SSH_HOST_RE.findall(cmd):
        if h.lower() not in hosts:
            hosts.append(h.lower())

    seen_rules: set[tuple] = set()
    for h in hosts:
        f = _check_host(h, pol)
        if f and (f["rule"], f["message"]) not in seen_rules:
            seen_rules.add((f["rule"], f["message"]))
            findings.append(f)

    if _NET_TOOL_RE.search(cmd) and not hosts:
        findings.append(_finding("network_egress", "medium", "alert",
                                 "Network tool used but its destination could not be identified"))
    return findings


# --------------------------------------------------------------------------
# Public checks
# --------------------------------------------------------------------------

def check_command(command: str, policy: dict | None = None, raw: bool = False,
                  parts: tuple | None = None) -> Verdict:
    """raw: also match text that is only printed, searched for or stored (see inert.py)."""
    pol = normalize_policy(policy)
    cmd = command or ""
    if not cmd.strip():
        return Verdict("allow", [], "empty command")

    text, path_text, code = parts or ((cmd, cmd, "") if raw else inert.split(cmd))
    findings = _scan(text, path_text, pol)
    if code:
        # A dangerous word in a script is often only a string there: ask when possible.
        findings += [dict(f, soft=True) if f["decision"] == "block" and f["rule"] != SELF_PROTECTION
                     else f for f in _scan(code, code, pol)]

    for key, rule, what in (("extra_block_patterns", "policy_custom", "policy pattern"),
                            ("extra_deny_paths", "policy_custom_path", "denied path pattern")):
        for pat in pol.get(key, []):
            if re.search(pat, cmd, re.I):
                findings.append(_finding(rule, "high", "block", "Matches custom %s: %s" % (what, pat)))
    return _verdict(_apply_ignores(findings, pol))


def check_process(cmdline: str, policy: dict | None = None) -> Verdict:
    """check_command for the command line of a program that is already running."""
    return check_command(cmdline, policy,
                         parts=inert.split_process(detect.split_cmdline(cmdline or ""), cmdline or ""))


def check_scripts(command: str, cwd: str) -> tuple[list[dict], str]:
    """Findings for files the command would run, and the text those findings are about.

    Only the block rules count here: a script may name a website or .env for good reasons.
    """
    findings: list[dict] = []
    texts: list[str] = []
    for name, kind, text, recent in unhide.script_files(inert.split(command)[0], cwd):
        if kind == "download":
            hits = [_finding("download_and_execute", "high", "block", "Runs a file that it has just downloaded")]
        elif kind == "shell":
            shell_text, _paths, code = inert.split(text)
            hits = _match(_BLOCK_RULES, "block", shell_text) + _match(_BLOCK_RULES, "block", code)
        else:
            hits = _match(_BLOCK_RULES, "block", text)
        if kind != "download" and recent:  # an older script with a clean-up step is ordinary work
            hits += _tree_delete(text)
        for f in hits:
            findings.append(dict(f, message="In %s: %s" % (name, f["message"]),
                                 **({} if f["rule"] == SELF_PROTECTION else {"soft": True, "script": name})))
        if hits:
            texts.append(name + "\0" + text)
    return findings, "\0".join(texts)


def _match(groups: list[dict], decision: str, text: str, depth: int = 2) -> list[dict]:
    """Findings for the text, its other readings and anything encoded in it."""
    if not text.strip():
        return []
    texts = [text] + unhide.views(text)
    found = [_finding(g["rule"], g["severity"], decision, g["message"]) for g in groups
             if any(re.search(pat, t) for t in texts for pat in g["patterns"])
             or "check" in g and any(g["check"](t) for t in texts)]
    if depth:
        for t in dict.fromkeys(d for x in texts for d in unhide.decoded(x)):
            found += [dict(f, message="Hidden as base64: " + f["message"])
                      for f in _match(groups, decision, t, depth - 1)]
    return found


def _sensitive(path_text: str, depth: int = 2) -> bool:
    texts = [path_text] + unhide.views(path_text)
    if any(SENSITIVE_PATH_RE.search(_mask_safe_env(t)) for t in texts) or unhide.secret_wildcard(path_text):
        return True
    return depth > 0 and any(_sensitive(d, depth - 1) for d in unhide.decoded(path_text))


# Deleting a folder through a program instead of a delete command. Build scripts do this too,
# so it is a question for the user where possible.
_TREE_DELETE = re.compile(
    r"(?i)\brmtree\s*\(|\bfs(?:p|\.promises)?\.rm(?:dir)?(?:Sync)?\s*\([^)]*recursive|\brm(?:dir)?Sync\s*\([^)]*recursive"
    r"|\bfse?\.(?:remove|emptyDir)(?:Sync)?\s*\(|\bFileUtils\.(?:rm_r|rm_rf|remove_dir)\b"
    r"|\[(?:System\.)?IO\.Directory\]::Delete\s*\([^)]*,|(?:^|[;&|(\n]\s*|\b(?:npx|bunx|pnpx)\s+)rimraf\s+\S"
    r"|\bfind\s+\S+\s+-delete\b")


def _tree_delete(text: str) -> list[dict]:
    if not any(_TREE_DELETE.search(t) for t in [text] + unhide.views(text)):
        return []
    return [dict(_finding("recursive_delete", "high", "block", "Deletes a whole folder from inside a program"), soft=True)]


def _folder_pattern(folder: str) -> str:
    parts = [p for p in re.split(r"[\\/]+", folder.strip()) if p]
    if not parts:
        return r"(?!)"
    drive = re.match(r"^([A-Za-z]):$", parts[0])
    head = r"(?:\b%s:|/(?:mnt/)?%s)" % (drive.group(1), drive.group(1)) if drive else r"[\\/]*" + re.escape(parts[0])
    return head + "".join(r"[\\/]+" + re.escape(p) for p in parts[1:]) + r"(?=$|[\\/\s\"'`;|&),])"


def _protected(text: str, pol: dict) -> list[dict]:
    out = []
    for folder in pol.get("protected_folders", []):
        pattern = _folder_pattern(folder)
        if any(re.search(pattern, t, re.I) for t in (text, re.sub(r"['\"^`]|\\(?= )", "", text))):
            out.append(_finding("protected_folder", "high", "block", "Touches a folder you protected: %s" % folder))
    return out


def _scan(text: str, path_text: str, pol: dict) -> list[dict]:
    findings: list[dict] = _tree_delete(text) + _protected(path_text, pol)
    if _sensitive(path_text):
        findings.append(_finding("sensitive_path", "high", "block",
                                 "Command touches a sensitive path (SSH/AWS keys, .env, credentials, browser secrets)"))
    for groups, decision in ((_BLOCK_RULES, "block"), (_ALERT_RULES, "alert")):
        findings += _match(groups, decision, text)
    findings.extend(_network_findings(text, pol))
    known = {f["message"] for f in findings}
    for t in unhide.views(text) + unhide.decoded(text):
        findings += [f for f in _network_findings(t, pol) if f.get("host") and f["message"] not in known]
    return findings


def action_id(target: str) -> str:
    return hashlib.sha256(target.strip().encode("utf-8", "replace")).hexdigest()


def with_scripts(verdict: Verdict, command: str, cwd: str | None) -> Verdict:
    """Add what the script files say to the verdict about a command."""
    found, text = check_scripts(command, cwd) if cwd else ([], "")
    if not found:
        return verdict
    v = _verdict(verdict.findings + found)
    v.scripts = text
    return v


def allow_option(target: str, verdict: Verdict) -> dict | None:
    """What the Allow button may allow for a blocked action, or None."""
    blocks = [f for f in verdict.findings if f["decision"] == "block"]
    if not blocks or any(f["rule"] == SELF_PROTECTION for f in blocks):
        return None
    # With a script the permission covers its contents too: a changed script asks again.
    option: dict = {"id": action_id(target + ("\0" + verdict.scripts if verdict.scripts else ""))}
    if all(f.get("host") for f in blocks):
        option["hosts"] = [f["host"] for f in blocks]
    return option


def apply_allowed(target: str, verdict: Verdict, policy: dict | None) -> Verdict:
    """Turn a block into an alert when the user allowed exactly this action."""
    ids = {x["id"] for x in (policy or {}).get("allow_exact", [])}
    option = allow_option(target, verdict) if ids else None
    if option is None or option["id"] not in ids:
        return verdict
    v = _verdict([dict(f, decision="alert") for f in verdict.findings])
    v.summary = "Allowed by you - " + v.summary
    return v


def _apply_ignores(findings: list, pol: dict) -> list:
    ignore = set(pol.get("ignore_rules", []) or [])
    out = []
    seen = set()
    for f in findings:
        if f["rule"] in ignore:
            continue
        key = (f["rule"], f["message"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _verdict(findings: list) -> Verdict:
    if not findings:
        return Verdict("allow", [], "no policy rule matched")
    decision = "block" if any(f["decision"] == "block" for f in findings) else "allow"
    # put blocks first, then by severity
    ordered = sorted(findings, key=lambda f: (0 if f["decision"] == "block" else 1,
                                              SEVERITY_RANK.get(f["severity"], 9)))
    summary = "; ".join("%s: %s" % (f["rule"], f["message"]) for f in ordered[:3])
    if len(ordered) > 3:
        summary += " (+%d more)" % (len(ordered) - 3)
    return Verdict(decision, ordered, summary)


def _is_write_tool(tool: str) -> bool:
    return (tool or "").lower() in {"write", "edit", "patch", "multiedit", "notebookedit",
                                    "create", "delete", "move", "apply_patch", "delete_tree"}


def _is_read_tool(tool: str) -> bool:
    return (tool or "").lower() in {"read", "glob", "grep", "list", "view", "notebookread"}


def check_path(path: str, tool: str = "read", project: Path | str | None = None,
               policy: dict | None = None) -> Verdict:
    pol = normalize_policy(policy)
    findings: list[dict] = []
    raw = (path or "").strip().strip('"').strip("'")
    if not raw:
        return Verdict("allow", [], "empty path")
    scan = _mask_safe_env(raw.replace("/", "\\"))

    if SENSITIVE_PATH_RE.search(scan):
        findings.append(_finding("sensitive_path", "high", "block",
                                 "Touches a sensitive path (keys / credentials / .env / browser secrets)"))
    findings += _protected(os.path.abspath(raw) if project is None else os.path.abspath(os.path.join(str(project), raw)), pol)
    if (tool or "").lower() == "delete_tree":
        findings.append(dict(_finding("destructive_command", "high", "block", "Deletes a whole folder"), soft=True))
    if _is_write_tool(tool) and _GUARD_FILES_RE.search(os.path.normpath(scan)):
        findings.append(_finding(SELF_PROTECTION, "critical", "block",
                                 "Tries to change AgentGuard's own files"))
    for pat in pol.get("extra_deny_paths", []):
        try:
            if re.search(pat, raw, re.I):
                findings.append(_finding("policy_custom_path", "high", "block",
                                         "Matches custom denied path pattern: %s" % pat))
        except re.error:
            continue

    if _is_write_tool(tool):
        try:
            p = Path(raw)
            if not p.is_absolute() and project is not None:
                p = Path(project) / p
            resolved = Path(os.path.abspath(str(p)))
            inside = False
            if project is not None:
                proj = Path(os.path.abspath(str(project)))
                try:
                    resolved.relative_to(proj)
                    inside = True
                except ValueError:
                    inside = False
            temp_ok = False
            try:
                resolved.relative_to(Path(tempfile.gettempdir()).resolve())
                temp_ok = True
            except ValueError:
                temp_ok = False
            systemish = False
            for env_key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
                base = os.environ.get(env_key)
                if base:
                    try:
                        resolved.relative_to(Path(os.path.abspath(base)))
                        systemish = True
                    except ValueError:
                        pass
            if systemish:
                findings.append(_finding("system_path_write", "critical", "block",
                                         "Write to a Windows system directory is blocked"))
            elif not inside and not temp_ok and not pol.get("allow_write_outside_project", False):
                findings.append(_finding("write_outside_project", "high", "block",
                                         "Write outside the project folder is blocked: %s" % raw))
        except (OSError, ValueError):
            pass

    findings = _apply_ignores(findings, pol)
    return _verdict(findings)
