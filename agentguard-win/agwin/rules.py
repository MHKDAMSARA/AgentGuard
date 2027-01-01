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
    decision: str = "allow"
    findings: list = field(default_factory=list)
    summary: str = "no policy rule matched"
    scripts: str = ""

    @property
    def severity(self) -> str:
        if not self.findings:
            return "none"
        return sorted((f.get("severity", "info") for f in self.findings),
                      key=lambda s: SEVERITY_RANK.get(s, 9))[0]

    @property
    def decision_word(self) -> str:
        if self.decision == "block":
            return "blocked"
        return "alert" if self.findings else "allowed"

    def to_dict(self) -> dict:
        return {"decision": self.decision, "severity": self.severity,
                "summary": self.summary, "findings": self.findings}


def _finding(rule: str, severity: str, decision: str, message: str) -> dict:
    return {"rule": rule, "severity": severity, "decision": decision, "message": message}


SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[\s\"'=/\\:(])"
    r"(?:"
    r"\.ssh(?=$|[\\/\s\"';,)|<>&])"
    r"|\.aws(?=$|[\\/\s\"';,)|<>&])"
    r"|\.gnupg(?=$|[\\/\s\"';,)|<>&])"
    r"|\.kube(?=$|[\\/\s\"';,)|<>&])"
    r"|\.azure(?=$|[\\/\s\"';,)|<>&])"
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
            r"(?i)\b(?:remove-item|ri|rmdir|rd|del|erase)\b[^\n]*\s(?:-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?|(?:/[a-z](?::[-a-z]+)?)*/s)\b",
            r"(?i)(?<![\w./\\-])(?:rmdir|rd|del|erase)(?:/[a-z])*/s\b",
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
    r"(?i)(?:^|[\s\"'|;&(]|[/\\](?=curl|wget))(?:(?:curl|wget)(?:\.exe)?|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|bitsadmin"
    r"|certutil\s+-urlcache|scp|sftp|ftp|ssh|nc|ncat|netcat|telnet|socat)(?=[\s\"'|;&)]|$)"
    r"|\b(?:python[\w.]*|py)\b[^\n]*\b(?:requests|urllib|httpx|aiohttp|socket)\b"
    r"|\bnode\b[^\n]*\b(?:fetch\s*\(|axios|https?\.request)\b"
)
_AT_HOST_RE = re.compile(r"(?<=[^\s\"'=])@([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\b")
_SSH_HOST_RE = re.compile(r"(?i)\b(?:ssh|nc|ncat|telnet|ftp|sftp)\s+(?:-[^\s]+\s+)*([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\b")


def _host_of_url(url: str) -> str:
    m = re.match(r"(?i)^(?:[a-z]+://|(?:https?|ftp):)[/\\]*([^/?#\\]+)", re.sub(r"[\t\r\n]", "", url.strip()))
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


_FETCH_RE = re.compile(r"(?i)(?:^|[\s\"'|;&(/\\])(?:(curl|wget)(?:\.exe)?|invoke-webrequest|iwr|invoke-restmethod|irm)"
                       r"(?=[\s\"'])([^\n|;&)]*)")
_WORD_RE = re.compile(r"\"[^\"]*\"|'[^']*'|[^\s\"']+")
_BARE_HOST_RE = re.compile(
    r"(?i)^(?:[^\s/@]+@)?(localhost|\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})"
    r"\.?(?::\d+)?(?:[/?#\\].*)?$")
_LONG_VALUE = (r"--(?:output|output-document|output-dir|output-file|data|data-[a-z]+|json|header|upload-file|user|"
               r"user-agent|referer|cookie|cookie-jar|request|form|form-string|proxy|config|max-time|connect-timeout|"
               r"write-out|cert|key|cacert|capath|retry|resolve|post-data|post-file|directory-prefix)")
_CMDLET_VALUE = (r"(?i:-(?:out[a-z]*|inf[a-z]*|me[a-z]*|hea[a-z]*|bo[a-z]*|con[a-z]*|user[a-z]*|cr[a-z]*|proxy|"
                 r"certificate[a-z]*|web[a-z]*|ses[a-z]*|ti[a-z]*|max[a-z]*))")
_VALUE_OPTIONS = {
    "curl": re.compile(r"^(?:-[a-zA-Z]{0,8}[oHdTuAebcxFKmwErtyYzCDPQUX]|%s|%s)$" % (_LONG_VALUE, _CMDLET_VALUE)),
    "wget": re.compile(r"^(?:-[a-zA-Z]{0,8}[oOePUaiADIRXBTtQwl]|%s|%s)$" % (_LONG_VALUE, _CMDLET_VALUE)),
    "": re.compile("^%s$" % _CMDLET_VALUE),
}


def _bare_hosts(cmd: str) -> list[str]:
    hosts = []
    for m in _FETCH_RE.finditer(cmd):
        takes_value = _VALUE_OPTIONS[(m.group(1) or "").lower()]
        skip = False
        for w in (x.strip("\"'") for x in _WORD_RE.findall(m.group(2))):
            if skip:
                skip = False
            elif w.startswith("-"):
                skip = bool(takes_value.match(w))
            elif _BARE_HOST_RE.match(w):
                hosts.append(_BARE_HOST_RE.match(w).group(1).lower())
            elif w.isalpha():
                break
    return hosts


def _network_findings(cmd: str, pol: dict) -> list:
    findings: list[dict] = []
    hosts: list[str] = []
    for url in _URL_RE.findall(cmd):
        h = _host_of_url(url)
        if h and h not in hosts:
            hosts.append(h)
    remote = _NET_TOOL_RE.search(cmd) or re.search(r"(?i)\brsync\b|\bgit@", cmd)
    for h in _AT_HOST_RE.findall(cmd) if remote else []:
        if h.lower() not in hosts:
            hosts.append(h.lower())
    for h in _SSH_HOST_RE.findall(cmd):
        if h.lower() not in hosts:
            hosts.append(h.lower())

    hosts += [h for h in dict.fromkeys(_bare_hosts(cmd)) if h not in hosts]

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


def check_command(command: str, policy: dict | None = None, raw: bool = False,
                  parts: tuple | None = None) -> Verdict:
    pol = normalize_policy(policy)
    cmd = command or ""
    if not cmd.strip():
        return Verdict("allow", [], "empty command")

    text, path_text, code = parts or ((cmd, cmd, "") if raw else inert.split(cmd))
    findings = _scan(text, path_text, pol)
    if code:
        findings += [dict(f, soft=True) if f["decision"] == "block" and f["rule"] != SELF_PROTECTION
                     else f for f in _scan(code, code, pol)]

    for key, rule, what in (("extra_block_patterns", "policy_custom", "policy pattern"),
                            ("extra_deny_paths", "policy_custom_path", "denied path pattern")):
        for pat in pol.get(key, []):
            if re.search(pat, cmd, re.I):
                findings.append(_finding(rule, "high", "block", "Matches custom %s: %s" % (what, pat)))
    return _verdict(_apply_ignores(findings, pol))


def check_process(cmdline: str, policy: dict | None = None) -> Verdict:
    return check_command(cmdline, policy,
                         parts=inert.split_process(detect.split_cmdline(cmdline or ""), cmdline or ""))


def check_scripts(command: str, cwd: str) -> tuple[list[dict], str]:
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
        if kind != "download" and recent:
            hits += _tree_delete(text)
        for f in hits:
            findings.append(dict(f, message="In %s: %s" % (name, f["message"]),
                                 **({} if f["rule"] == SELF_PROTECTION else {"soft": True, "script": name})))
        if hits:
            texts.append(name + "\0" + text)
    return findings, "\0".join(texts)


def _match(groups: list[dict], decision: str, text: str, depth: int = 2) -> list[dict]:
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
    found, text = check_scripts(command, cwd) if cwd else ([], "")
    if not found:
        return verdict
    v = _verdict(verdict.findings + found)
    v.scripts = text
    return v


def allow_option(target: str, verdict: Verdict) -> dict | None:
    blocks = [f for f in verdict.findings if f["decision"] == "block"]
    if not blocks or any(f["rule"] == SELF_PROTECTION for f in blocks):
        return None
    option: dict = {"id": action_id(target + ("\0" + verdict.scripts if verdict.scripts else ""))}
    if all(f.get("host") for f in blocks):
        option["hosts"] = [f["host"] for f in blocks]
    return option


def apply_allowed(target: str, verdict: Verdict, policy: dict | None) -> Verdict:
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
