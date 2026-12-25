"""Show the rules what a disguised command really says.

views()        - other readings of the text: quotes and escapes inside words removed,
                 joined strings, variables filled in
decoded()      - text hidden as base64
script_files() - files (and package.json scripts) that the command would run

This reads text only and never runs anything. It covers the usual tricks. A program can
always build a command in a way that only running it would show.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import os
import re
import time
from pathlib import Path

from . import inert

MAX_TEXT = 200_000
MAX_FILE = 512 * 1024
_SHELL_EXT = (".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd")
_CODE_EXT = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl")

# -- other readings of a command -------------------------------------------

_ASSIGN = re.compile(r"(?:^|[\s;&|({])(?:\$(?:env:)?(\w+)\s*=\s*|(?:export\s+|set\s+\"?)?(\w+)=)"
                     r"((?:'[^'\n]*'|\"[^\"\n]*\"|[^\s;&|'\"(){}]+)(?:\s*\+\s*(?:'[^'\n]*'|\"[^\"\n]*\"))*)")
_ESCAPED_CHAR = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-3][0-7]{2})")
_CHAR_CODE = re.compile(r"(?i)\[char\]\s*(0x[0-9a-f]{1,4}|\d{1,5})")


def _char(code: int) -> str:
    return "'%s'" % chr(code) if 32 <= code < 127 else ""


def _plain(text: str) -> str:
    """The text as the shell reads it: no quotes, no escapes inside words."""
    t = _CHAR_CODE.sub(lambda m: _char(int(m.group(1), 0)), text)
    t = _ESCAPED_CHAR.sub(lambda m: chr(int(m.group(1), 16) if m.group(1) else int(m.group(2), 8)), t)
    t = re.sub(r"\$\{IFS[^}]*\}|\$IFS(?:\$\d)?", " ", t)
    t = re.sub(r"[\\^`]\r?\n", " ", t)                      # continued line
    t = re.sub(r"(['\"])\s*\+\s*(['\"])", "", t)            # 'a'+'b'
    t = re.sub(r"(['\"])\s*,\s*[\[(]?\s*(?=['\"])", " ", t)  # ["a", "b"], ('a', ['b'])
    t = re.sub(r"\$(?=['\"])", "", t)                       # $'..'
    t = re.sub(r"['\"^`]|\$@|\$\*", "", t)
    return re.sub(r"\\(?=[A-Za-z.-])", "", t)


def _fill_variables(text: str) -> str:
    values: dict[str, str] = {}
    for m in _ASSIGN.finditer(text):
        value = re.sub(r"(['\"])\s*\+\s*(['\"])", "", m.group(3))
        if len(value) <= 2000:
            values[(m.group(1) or m.group(2)).lower()] = value.strip("'\"")
    if not values:
        return text
    ref = re.compile(r"\$\{(?:env:)?(\w+)\}|\$(?:env:)?(\w+)|%(\w+)%|!(\w+)!")
    for _ in range(3):
        new = ref.sub(lambda m: values.get(next(g for g in m.groups() if g).lower(), m.group(0)), text)
        if new == text or len(new) > MAX_TEXT:
            break
        text = new
    return text


def views(text: str) -> list[str]:
    """Readings that differ from the text itself."""
    text = text[:MAX_TEXT]
    out: list[str] = []
    for t in (_plain(text), _plain(_fill_variables(text))):
        if t != text and t not in out:
            out.append(t)
    return out


_SECRET_NAMES = (".env", ".ssh", ".aws", ".npmrc", ".netrc", ".git-credentials", "id_rsa", "id_ed25519")


def secret_wildcard(text: str) -> bool:
    """cat .e?v, type id_r*"""
    for word in re.findall(r"[^\s'\"=;|&<>()]+", text[:MAX_TEXT]):
        for part in re.split(r"[\\/]", word):
            literal = len(re.sub(r"\[[^\]]*\]|[*?]", "", part))
            if re.search(r"[*?\[]", part) and any(
                    literal >= (4 if n[0] != "." else 3) and fnmatch.fnmatchcase(n, part.lower())
                    for n in _SECRET_NAMES):
                return True
    return False


# -- encoded text ----------------------------------------------------------

_B64_HINT = re.compile(r"(?i)\s[-/]e(?:c|nc\w*|ncodedcommand)?\s|base64")
_B64 = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")


def decoded(text: str) -> list[str]:
    """Readable text that is hidden as base64 in a command that decodes base64."""
    out: list[str] = []
    joined = re.sub(r"(['\"])\s*\+\s*(['\"])", "", text[:MAX_TEXT])
    if not _B64_HINT.search(joined):
        return out
    for token in _B64.findall(joined)[:50]:
        try:
            raw = base64.b64decode(token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 4))
        except (binascii.Error, ValueError):
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                t = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if t and sum(c in "\t\r\n" or 32 <= ord(c) < 127 for c in t) >= 0.9 * len(t):
                out.append(t)
                break
    return out


# -- files that a command runs ---------------------------------------------

_RUNNERS = re.compile(r"^(?:(?:ba|z|da|k)?sh|source|\.|call|start|start-process|python[\d.]*w?|pyw?|node|deno|bun|tsx"
                      r"|ts-node|perl|ruby|powershell|pwsh|cmd|cscript|wscript)$")
_WRAPPERS = {"sudo", "env", "time", "nohup", "command", "exec", "&", "npx", "uv", "winpty"}
_DOWNLOAD = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|bitsadmin|certutil"
                       r"|start-bitstransfer|downloadfile)\b")
_COMMENT = re.compile(r"(?im)^\s*(?:#|//|::|rem\s).*$")


def _words(seg: str) -> list[str]:
    return [w.replace('"', "").replace("'", "")
            for w in re.findall(r"(?:[^\s'\"]|'[^']*'|\"[^\"]*\")+", seg)]


def _resolve(word: str, cwd: str) -> str:
    m = re.match(r"^/([a-zA-Z])(/.*)?$", word)  # Git Bash: /d/app
    if m and os.name == "nt":
        word = "%s:%s" % (m.group(1), m.group(2) or "/")
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(word)))


def _read(path: str) -> str | None:
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            raw = f.read(MAX_FILE)
    except (OSError, ValueError):
        return None
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return None if b"\0" in raw[:4096] else raw.decode("utf-8", "replace")


def _recent(path: str) -> bool:
    try:
        return time.time() - os.path.getmtime(path) < 86400
    except OSError:
        return True


def _package_script(words: list[str], cwd: str) -> tuple[str, str] | None:
    """npm run build -> the command behind it."""
    if len(words) < 2 or inert._name(words[0]).split(".")[0] not in ("npm", "pnpm", "yarn", "bun"):
        return None
    rest = [w for w in words[1:] if not w.startswith("-")]
    if rest and rest[0] in ("run", "run-script"):
        rest = rest[1:]
    if not rest:
        return None
    try:
        with open(os.path.join(cwd, "package.json"), encoding="utf-8-sig") as f:
            scripts = json.load(f).get("scripts") or {}
        found = [str(scripts[n]) for n in ("pre" + rest[0], rest[0], "post" + rest[0]) if n in scripts]
    except (OSError, ValueError, AttributeError):
        return None
    return ("package.json script '%s'" % rest[0], "\n".join(found)) if found else None


def script_files(command: str, cwd: str, depth: int = 3) -> list[tuple[str, str, str, bool]]:
    """[(name, kind, text, changed today)] of what the command runs; kind: shell, code or download."""
    out: list[tuple[str, str, str, bool]] = []
    seen: set[str] = set()

    def visit(cmd: str, here: str, left: int) -> None:
        segs = inert._segments(cmd[:MAX_TEXT])
        parts = [cmd[a:b] for a, b, _ in segs] if segs else re.split(r"[;&|\n]", cmd[:MAX_TEXT])
        fetched = ""
        for seg in parts[:200]:
            words = _words(seg.strip().lstrip("({@& "))
            while words and (words[0].lower() in _WRAPPERS or re.match(r"^\w+=", words[0])):
                words = words[1:]
            if not words:
                continue
            name = inert._name(words[0])
            if name in ("cd", "pushd", "set-location", "sl") and len(words) > 1:
                here = _resolve([w for w in words if w.lower() != "/d"][-1], here)
                continue
            package = _package_script(words, here)
            if package:
                key = here + package[0]
                if key not in seen:
                    seen.add(key)
                    out.append((package[0], "shell", package[1], False))
                    if left:
                        visit(package[1], here, left - 1)
                continue
            if _DOWNLOAD.search(seg):
                fetched += " " + seg
            for word in _run_targets(name, words):
                path = _resolve(word, here)
                base = os.path.basename(path)
                if path.lower() in seen:
                    continue
                if fetched and re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(base), fetched):
                    seen.add(path.lower())
                    out.append((base, "download", "", True))
                    break
                text = _read(path)
                if text is None:
                    continue
                seen.add(path.lower())
                ext = Path(path).suffix.lower()
                first = text.split("\n", 1)[0]
                shell = ext in _SHELL_EXT or (ext not in _CODE_EXT and (
                    "sh" in first if first.startswith("#!") else re.match(r"^(?:\w*sh|source|\.|call|cmd|pwsh|powershell)$", name)))
                text = _COMMENT.sub("", text)
                out.append((base, "shell" if shell else "code", text, _recent(path)))
                if shell and left:
                    visit(text, here, left - 1)
                break

    visit(command, cwd, depth)
    return out


def _run_targets(name: str, words: list[str]) -> list[str]:
    if _RUNNERS.match(name):
        inline = {"-c", "-e", "-m", "-command", "--eval", "-p"}
        rest = []
        for w in words[1:]:
            if w.lower() in inline:
                break  # code on the command line itself, which the rules already see
            if not w.startswith("-") and w.lower() not in ("/c", "/k", "/d", "/s", "/q", "run"):
                rest.append(w)
        return rest[:3]
    first = words[0]
    known = Path(first).suffix.lower() in _SHELL_EXT + _CODE_EXT
    return [first] if known or re.match(r"^\.{0,2}[\\/]", first) else []
