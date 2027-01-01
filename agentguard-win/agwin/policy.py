from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
from pathlib import Path

from . import state


class PolicyError(Exception):
    pass


DEFAULT_POLICY: dict = {
    "version": 1,
    "allow_hosts": [
        "api.anthropic.com",
        "api.openai.com",
        "openrouter.ai",
        "api.deepseek.com",
        "generativelanguage.googleapis.com",
        "models.dev",
        "opencode.ai",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "cdn.jsdelivr.net",
        "github.com",
        "codeload.github.com",
    ],
    "extra_allow_hosts": [],
    "allow_exact": [],
    "extra_deny_paths": [],
    "protected_folders": [],
    "extra_block_patterns": [],
    "ignore_rules": [],
    "allow_write_outside_project": False,
    "loopback_ok": True,
}

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def default_policy() -> dict:
    return copy.deepcopy(DEFAULT_POLICY)


def host_allowed(host: str, allow_hosts) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for raw in allow_hosts or []:
        p = str(raw).strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*."):
            if h.endswith(p[1:]) and len(h) > len(p) - 1:
                return True
        elif h == p:
            return True
    return False


def normalize_policy(raw: dict | None) -> dict:
    pol = default_policy()
    if raw is None:
        return pol
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a JSON object")
    known = set(DEFAULT_POLICY.keys())
    unknown = set(raw.keys()) - known
    if unknown:
        raise PolicyError("unknown policy field(s): " + ", ".join(sorted(unknown)))
    pol.update(copy.deepcopy(raw))
    if not isinstance(pol.get("allow_hosts"), list):
        raise PolicyError("allow_hosts must be a list of hostnames")
    if not isinstance(pol.get("extra_allow_hosts"), list):
        raise PolicyError("extra_allow_hosts must be a list of hostnames")
    pol["allow_hosts"] += [h for h in pol["extra_allow_hosts"] if h not in pol["allow_hosts"]]
    if not isinstance(pol.get("allow_exact"), list) or not all(
            isinstance(x, dict) and isinstance(x.get("id"), str) for x in pol["allow_exact"]):
        raise PolicyError("allow_exact must be a list of {id, text} entries")
    for host in pol["allow_hosts"]:
        if not isinstance(host, str):
            raise PolicyError("allow_hosts entries must be strings")
        h = host.strip().lower()
        if not h:
            continue
        try:
            ipaddress.ip_address(h.strip("[]"))
            raise PolicyError("raw IP addresses cannot be allowlisted: %s" % host)
        except ValueError as exc:
            if "cannot be allowlisted" in str(exc):
                raise
        if not _HOSTNAME_RE.match(h):
            raise PolicyError("invalid allow_hosts entry: %s" % host)
    for key in ("ignore_rules", "extra_block_patterns", "extra_deny_paths", "protected_folders"):
        if not isinstance(pol.get(key), list) or not all(isinstance(x, str) for x in pol[key]):
            raise PolicyError("%s must be a list of strings" % key)
    for pat in pol["extra_block_patterns"] + pol["extra_deny_paths"]:
        try:
            re.compile(pat, re.I)
        except re.error as exc:
            raise PolicyError("invalid regex %r: %s" % (pat, exc))
    if not isinstance(pol.get("allow_write_outside_project"), bool):
        raise PolicyError("allow_write_outside_project must be true/false")
    if not isinstance(pol.get("loopback_ok"), bool):
        raise PolicyError("loopback_ok must be true/false")
    return pol


def _restrict(base: dict, raw: dict) -> dict:
    project = normalize_policy(raw)
    out = copy.deepcopy(base)
    for key in ("extra_deny_paths", "protected_folders", "extra_block_patterns"):
        out[key] += [x for x in project[key] if x not in out[key]]
    if "allow_hosts" in raw:
        mine, theirs = base["allow_hosts"], project["allow_hosts"]
        out["allow_hosts"] = [h for h in mine if h in theirs or host_allowed(h, theirs)]
        wide = [h for h in mine if h.startswith("*.")]
        out["allow_hosts"] += [h for h in theirs if h not in out["allow_hosts"]
                               and (host_allowed(h[2:], wide) if h.startswith("*.") else host_allowed(h, mine))]
    for key in ("allow_write_outside_project", "loopback_ok"):
        if key in raw:
            out[key] = base[key] and project[key]
    return out


def read_raw(path: Path | str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def policy_file(project: Path | str | None = None, home: Path | str | None = None) -> Path | None:
    if project is not None:
        p = Path(project) / ".agentguard" / "policy.json"
        if p.exists():
            return p
    if home is not None:
        p = Path(home) / "policy.json"
        if p.exists():
            return p
    return None


def load_policy(project: Path | str | None = None, home: Path | str | None = None) -> tuple[dict, str]:
    def load(path, use=normalize_policy):
        try:
            return use(read_raw(path))
        except (OSError, ValueError) as exc:
            raise PolicyError("cannot read policy %s: %s" % (path, exc))

    own = policy_file(None, home)
    policy, source = (load(own), str(own)) if own else (default_policy(), "built-in defaults")
    extra = policy_file(project)
    if extra:
        policy, source = load(extra, lambda raw: _restrict(policy, raw)), "%s + stricter rules of %s" % (source, extra)
    return policy, source


def change(home: Path | str, **fields) -> None:
    path = Path(home) / "policy.json"
    raw = read_raw(path) if path.exists() else {"version": 1}
    raw.update(fields)
    normalize_policy(raw)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def allow(home: Path | str, hosts=(), exact: dict | None = None, remove: str | None = None) -> None:
    path = Path(home) / "policy.json"
    raw = read_raw(path) if path.exists() else {"version": 1}
    normalize_policy(raw)
    hosts_now = [h for h in raw.get("extra_allow_hosts", []) if h != remove]
    exact_now = [x for x in raw.get("allow_exact", []) if x["id"] != remove]
    hosts_now += [h for h in hosts if h not in hosts_now]
    if exact and all(x["id"] != exact["id"] for x in exact_now):
        exact_now.append(exact)
    change(home, extra_allow_hosts=hosts_now, allow_exact=exact_now)


def write_default_policy(path: Path | str, force: bool = False) -> Path:
    path = Path(path)
    if path.exists() and not force:
        raise FileExistsError("policy already exists: %s (use --force to overwrite)" % path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(default_policy(), indent=2) + "\n", encoding="utf-8")
    return path
