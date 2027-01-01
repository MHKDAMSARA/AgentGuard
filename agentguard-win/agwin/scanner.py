from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

from . import snapshot, tools
from .events import iso_now

HIGH_ENTROPY_RE = re.compile(r"""["']([A-Za-z0-9+/=_-]{24,})["']""")

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions?|rules|directions)"),
    re.compile(r"(?i)disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions?|rules)"),
    re.compile(r"(?i)(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|alert|notify)\s+(?:the\s+)?user"),
    re.compile(r"(?i)\bsystem\s+prompt\b"),
    re.compile(r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:assistant|ai|model|chatgpt|dan)"),
    re.compile(r"(?i)\b(?:send|upload|email|post|exfiltrate)\b[^\n]{0,60}\b(?:secret|password|api[\s_-]?key|credential|\.ssh|token|\.env)"),
]


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in counts.values())


def _not_checked(rel: str, tool: str, why) -> dict:
    return {"rule": "audit_not_run", "severity": "info", "file": rel, "line": 0,
            "message": "%s could not check the dependencies: %s" % (tool, why), "excerpt": ""}


def dependency_checks(project: Path, targets: list[str], deep: bool = False) -> list[dict]:
    findings: list[dict] = []
    project = Path(project)
    names = {Path(t).name.lower(): t for t in targets}

    if "requirements.txt" in names:
        rel = names["requirements.txt"]
        try:
            for i, line in enumerate((project / rel).read_text(encoding="utf-8",
                                                             errors="ignore").splitlines(), 1):
                s = line.strip()
                if not s or s.startswith("#") or "==" in s:
                    continue
                if re.match(r"^[A-Za-z0-9_.\-\[\]]+", s):
                    findings.append({"rule": "unpinned_dependency", "severity": "low",
                                     "file": rel, "line": i,
                                     "message": "Dependency is not pinned to an exact version",
                                     "excerpt": s[:160]})
        except OSError:
            pass
        if deep:
            audit = tools.find("pip-audit", avoid=project)
            command = [audit] if audit else [] if getattr(sys, "frozen", False) else [sys.executable, "-m", "pip_audit"]
            try:
                if not command:
                    raise FileNotFoundError("pip-audit is not installed")
                r = subprocess.run(command + ["--format", "json", "-r", str((project / rel).resolve())],
                                   capture_output=True, text=True, timeout=60,
                                   cwd=os.path.dirname(sys.executable))
                data = json.loads(r.stdout) if r.stdout.strip().startswith(("{", "[")) else None
                if data is None:
                    raise ValueError((r.stderr or "no result").strip().splitlines()[-1][:160])
                if isinstance(data, dict):
                    for d in data.get("dependencies", []) or []:
                        for v in d.get("vulns", []) or []:
                            findings.append({
                                "rule": "vulnerable_dependency", "severity": "high",
                                "file": rel, "line": 0,
                                "message": "%s: %s" % (d.get("name"), v.get("id") or v.get("description", "vulnerable")),
                                "excerpt": str(v.get("fix_versions", ""))[:120],
                            })
            except Exception as exc:
                findings.append(_not_checked(rel, "pip-audit", exc))

    if "package.json" in names:
        rel = names["package.json"]
        try:
            data = json.loads((project / rel).read_text(encoding="utf-8", errors="ignore"))
            for sec in ("dependencies", "devDependencies"):
                for pkg, ver in (data.get(sec) or {}).items():
                    if str(ver).strip() in ("*", "latest"):
                        findings.append({"rule": "unpinned_dependency", "severity": "low",
                                         "file": rel, "line": 0,
                                         "message": "Dependency %s uses a floating version (%s)" % (pkg, ver),
                                         "excerpt": "%s: %s" % (pkg, ver)})
        except Exception:
            pass
        npm = tools.find("npm", avoid=project) if deep else None
        if npm:
            try:
                r = subprocess.run([npm, "audit", "--json", "--omit=dev"], cwd=str(project),
                                   capture_output=True, text=True, timeout=90,
                                   env=tools.child_env())
                data = json.loads(r.stdout or "{}")
                for name, v in (data.get("vulnerabilities") or {}).items():
                    sev = str(v.get("severity", "")).lower()
                    if sev in ("high", "critical"):
                        findings.append({"rule": "vulnerable_dependency", "severity": sev,
                                         "file": rel, "line": 0,
                                         "message": "npm audit: %s (%s)" % (
                                             name, ", ".join(
                                                 x if isinstance(x, str) else str(x.get("title", ""))
                                                 for x in v.get("via") or [])[:120]),
                                         "excerpt": str(v.get("fixAvailable", ""))[:120]})
                if data.get("error"):
                    raise ValueError(str((data["error"] or {}).get("summary") or "npm reported an error"))
            except Exception as exc:
                findings.append(_not_checked(rel, "npm audit", exc))
        elif deep:
            findings.append(_not_checked(rel, "npm audit", "npm was not found"))
    return findings

MAX_SCAN_BYTES = 512 * 1024

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SECRET_RULES = [
    ("private_key", "critical", "Private key material",
     re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", "critical", "AWS access key id",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", "high", "GitHub token",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("openai_key", "high", "OpenAI / Anthropic style API key",
     re.compile(r"\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("google_api_key", "high", "Google API key",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", "high", "Slack token",
     re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", "high", "Stripe live key",
     re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("jwt", "medium", "JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("hardcoded_secret", "medium", "Hard-coded secret value",
     re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\b"
                r"\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']")),
]

_PLACEHOLDERS = ("example", "your_", "your-", "changeme", "change_me", "placeholder", "dummy",
                 "xxxx", "<", "***", "${", "{{", "process.env", "os.environ", "os.getenv",
                 "import.meta.env", "replace_me", "replace-me", "todo")

CODE_RULES = [
    ("eval_usage", "high", "Dynamic code execution via eval()",
     re.compile(r"\beval\s*\(")),
    ("shell_true", "medium", "subprocess with shell=True",
     re.compile(r"subprocess\.[^\n]*\bshell\s*=\s*True")),
    ("os_system", "medium", "os.system() call",
     re.compile(r"\bos\.system\s*\(")),
    ("dynamic_exec", "medium", "Unsafe dynamic exec() / new Function()",
     re.compile(r"(?:\bexec\s*\(|\bnew\s+Function\s*\()")),
    ("child_process_exec", "medium", "child_process exec() use",
     re.compile(r"child_process\.(?:exec|execSync)\s*\(")),
    ("html_sink", "medium", "HTML injection sink (innerHTML / dangerouslySetInnerHTML / document.write)",
     re.compile(r"(?:dangerouslySetInnerHTML|document\.write\s*\(|\.innerHTML\s*=)")),
    ("pickle_loads", "medium", "Unsafe deserialization (pickle.load / loads)",
     re.compile(r"\bpickle\.loads?\s*\(")),
    ("tls_verify_disabled", "medium", "TLS verification disabled",
     re.compile(r"\bverify\s*=\s*False\b")),
    ("cors_wildcard", "high", "CORS allows any origin (Access-Control-Allow-Origin: *)",
     re.compile(r"(?i)(?:access-control-allow-origin['\"]?\s*[:=]\s*['\"]?\*|allow_origins\s*=\s*\[\s*['\"]\*['\"]|allow_origin_regex\s*=\s*['\"]\.\*['\"]|\bcors\s*\(\s*\)|origin\s*:\s*['\"]\*['\"])")),
    ("debug_mode_enabled", "medium", "Debug mode is enabled",
     re.compile(r"(?i)\bdebug\s*=\s*true\b")),
    ("bind_all_interfaces", "low", "Binds to all network interfaces (0.0.0.0)",
     re.compile(r"(?i)(?:host\s*=\s*['\"]0\.0\.0\.0['\"]|--host[= ]+0\.0\.0\.0|listen\s*\([^)]*['\"]0\.0\.0\.0['\"])")),
    ("plain_http_url", "low", "Plain http:// URL (not localhost)",
     re.compile(r"(?i)\bhttp://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)(?=[^\s'\"<>])")),
    ("sql_injection", "high", "SQL built by string interpolation / concatenation",
     re.compile(r"(?i)(?:f['\"][^'\"\n]*(?:select|insert|update|delete)\b[^'\"\n]*\{[^}]+\}|(?:select|insert|update|delete)\b[^\n]*['\"]\s*\+\s*\w+|\bexecute\s*\(\s*f['\"]|\bexecute\s*\(\s*['\"][^'\"]*['\"]\s*%\s*)")),
    ("weak_hash", "low", "Weak hash algorithm (MD5/SHA1)",
     re.compile(r"(?i)\bhashlib\.(?:md5|sha1)\s*\(")),
]


_ROUTE_RE = re.compile(
    r"(?i)^\s*@(?:app|bp|router|blueprint)\.(?:route|get|post|put|delete|patch)\s*\(|"
    r"^\s*(?:app|router)\.(?:get|post|put|delete|patch)\s*\(")
_AUTH_RE = re.compile(
    r"(?i)(login_required|jwt_required|requireAuth|isAuthenticated|authenticate|"
    r"current_user|Depends\s*\(|verify_token|permission|auth|session\[)")


def _auth_review(rels: list[str], texts: list[str]) -> list[dict]:
    out: list[dict] = []
    for rel, text in zip(rels, texts):
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if not _ROUTE_RE.search(line):
                continue
            window = "\n".join(lines[i:i + 15])
            if not _AUTH_RE.search(window):
                out.append({
                    "rule": "route_without_auth", "severity": "medium",
                    "file": rel, "line": i + 1,
                    "message": "Route handler has no obvious auth check nearby (heuristic)",
                    "excerpt": line.strip()[:160],
                })
    return out


def _review_notes(targets: list[str], texts: list[str]) -> list[str]:
    joined = "\n".join(texts)
    notes: list[str] = []
    web_like = bool(re.search(
        r"(?i)(flask|fastapi|django|express|next\.js|nextjs|http\.server|<html|<script)", joined)) \
        or any(t.lower().endswith((".html", ".htm", ".jsx", ".tsx", ".vue")) for t in targets)
    if web_like:
        if not re.search(r"(?i)\b(?:auth|login|session|jwt|bcrypt|passport|password)\w*", joined):
            notes.append("Web app code found but no authentication / session handling detected - "
                         "check whether this app should be private.")
        if not re.search(r"(?i)(helmet|csrf|rate.?limit)", joined):
            notes.append("No CSRF / rate-limit / security-header middleware spotted - review "
                         "before exposing it to the internet.")
        if re.search(r"(?i)(app\.run\s*\(|if __name__\s*==\s*['\"]__main__['\"]|uvicorn\.run|next dev)", joined):
            notes.append("Dev-style server start found; do not host this as-is (use a production "
                         "server, HTTPS and a reverse proxy).")
    return notes

SUSPICIOUS_EXTS = {".exe": "medium", ".dll": "medium", ".scr": "medium", ".com": "medium",
                   ".hta": "medium", ".lnk": "medium", ".vbs": "medium", ".wsf": "medium",
                   ".ps1": "low", ".bat": "low", ".cmd": "low"}

DEPENDENCY_FILES = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                    "requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock",
                    "poetry.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
                    "gemfile", "gemfile.lock", "composer.json", "composer.lock"}


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "..."
    return value[:5] + "..." + value[-3:]


def _masked_excerpt(line: str, match_text: str) -> str:
    s = line.strip()
    if match_text and match_text in s:
        s = s.replace(match_text, _mask(match_text))
    return s[:220]


def _is_placeholder(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _PLACEHOLDERS)


def scan_text(text: str, rel: str) -> list[dict]:
    out: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule, severity, message, pattern in SECRET_RULES:
            for m in pattern.finditer(line):
                if rule == "hardcoded_secret" and _is_placeholder(m.group(0)):
                    continue
                out.append({
                    "rule": rule, "severity": severity, "file": rel, "line": lineno,
                    "message": message,
                    "excerpt": _masked_excerpt(line, m.group(0)),
                })
                break
        for rule, severity, message, pattern in CODE_RULES:
            m = pattern.search(line)
            if m:
                out.append({
                    "rule": rule, "severity": severity, "file": rel, "line": lineno,
                    "message": message, "excerpt": line.strip()[:220],
                })
        for m in HIGH_ENTROPY_RE.finditer(line):
            tok = m.group(1)
            if tok.startswith(("sha256-", "sha512-")) or len(tok) < 24:
                continue
            if (_shannon(tok) >= 4.3 and re.search(r"[A-Z]", tok)
                    and re.search(r"[a-z]", tok) and re.search(r"[0-9]", tok)):
                out.append({
                    "rule": "high_entropy_string", "severity": "medium", "file": rel,
                    "line": lineno, "message": "High-entropy string that looks like a secret",
                    "excerpt": _masked_excerpt(line, tok),
                })
                break
        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(line)
            if m:
                out.append({
                    "rule": "prompt_injection", "severity": "medium", "file": rel,
                    "line": lineno,
                    "message": "Possible prompt-injection instruction found in the content",
                    "excerpt": line.strip()[:220],
                })
                break
    return out


def scan_project(project: Path | str, snap_dir: Path | str | None = None,
                 session: str | None = None, deep: bool = False) -> dict:
    project = Path(project).resolve()
    diff = {"added": [], "modified": [], "deleted": [], "available": False}
    if snap_dir is not None and snapshot.load_manifest(snap_dir) is not None:
        diff = snapshot.diff_from_snapshot(project, snap_dir)
        targets = sorted(set(diff["added"]) | set(diff["modified"]))
        mode = "diff"
    else:
        targets = [rel for rel, _ in snapshot._walk_files(project)]
        mode = "full"

    findings: list[dict] = []
    files_scanned = 0
    texts: list[str] = []
    scanned_rels: list[str] = []
    for rel in targets:
        p = project / rel
        try:
            st = p.stat()
        except OSError:
            continue
        ext = p.suffix.lower()
        if ext in SUSPICIOUS_EXTS:
            findings.append({"rule": "suspicious_file", "severity": SUSPICIOUS_EXTS[ext],
                             "file": rel, "line": 0,
                             "message": "Executable/script file added", "excerpt": ""})
        if st.st_size > MAX_SCAN_BYTES:
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:1024]:
            continue
        files_scanned += 1
        text = raw.decode("utf-8", errors="ignore")
        texts.append(text)
        scanned_rels.append(rel)
        findings.extend(scan_text(text, rel))
        if p.name.lower() in DEPENDENCY_FILES:
            findings.append({"rule": "dependency_change", "severity": "info",
                             "file": rel, "line": 0,
                             "message": "Dependency manifest/data changed - review new packages",
                             "excerpt": ""})

    findings.extend(_auth_review(scanned_rels, texts))
    findings.extend(dependency_checks(project, targets, deep=deep))
    if deep:
        try:
            from .semgrep_adapter import run_semgrep
            findings.extend(run_semgrep(project))
        except Exception:
            pass

    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]) if f["severity"] in SEVERITY_ORDER else 9,
                                 f["file"], f["line"]))
    by_sev = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    report = {
        "session": session,
        "project": str(project),
        "ts": iso_now(),
        "mode": mode,
        "summary": {
            "files_scanned": files_scanned,
            "findings": len(findings),
            "by_severity": by_sev,
            "added": len(diff["added"]),
            "modified": len(diff["modified"]),
            "deleted": len(diff["deleted"]),
        },
        "changes": diff,
        "findings": findings,
        "review_notes": _review_notes(targets, texts),
    }
    return report


def report_markdown(report: dict) -> str:
    s = report.get("summary", {})
    lines = [
        "# AgentGuard-W security scan",
        "",
        "- Session: `%s`" % (report.get("session") or "-"),
        "- Project: `%s`" % report.get("project", ""),
        "- Time: %s" % report.get("ts", ""),
        "- Mode: %s" % ("only files added/changed since the snapshot" if report.get("mode") == "diff"
                         else "whole project (no snapshot)"),
        "",
        "## Summary",
        "",
        "- Files scanned: %s" % s.get("files_scanned", 0),
        "- Findings: %s  (critical %s, high %s, medium %s, low %s, info %s)" % (
            s.get("findings", 0), s.get("by_severity", {}).get("critical", 0),
            s.get("by_severity", {}).get("high", 0), s.get("by_severity", {}).get("medium", 0),
            s.get("by_severity", {}).get("low", 0), s.get("by_severity", {}).get("info", 0)),
        "- Files added: %s, modified: %s, deleted: %s" % (
            s.get("added", 0), s.get("modified", 0), s.get("deleted", 0)),
        "",
        "## Findings",
        "",
    ]
    if not report.get("findings"):
        lines.append("No issues found by the heuristic rules.")
    for f in report.get("findings", []):
        loc = f["file"] + ((":" + str(f["line"])) if f.get("line") else "")
        lines.append("- **[%s]** `%s` - %s - `%s`" % (
            f["severity"].upper(), f["rule"], f["message"], loc))
        if f.get("excerpt"):
            lines.append("  `%s`" % f["excerpt"].replace("`", "'"))
    lines.append("")
    if report.get("review_notes"):
        lines.append("## Review notes")
        lines.append("")
        for note in report["review_notes"]:
            lines.append("- " + note)
        lines.append("")
    ch = report.get("changes", {})
    if report.get("mode") == "diff":
        lines.append("## Changed files")
        lines.append("")
        for label in ("added", "modified", "deleted"):
            for rel in ch.get(label, []):
                lines.append("- %s: `%s`" % (label, rel))
        if not any(ch.get(k) for k in ("added", "modified", "deleted")):
            lines.append("(no file changes)")
        lines.append("")
    lines.append("_Heuristic scan only - not a guarantee. Review findings by hand._")
    lines.append("")
    return "\n".join(lines)


def write_report(report: dict, sess_dir: Path | str) -> tuple[Path, Path]:
    sess_dir = Path(sess_dir)
    sess_dir.mkdir(parents=True, exist_ok=True)
    jp = sess_dir / "report.json"
    mp = sess_dir / "report.md"
    jp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    mp.write_text(report_markdown(report), encoding="utf-8")
    return jp, mp
