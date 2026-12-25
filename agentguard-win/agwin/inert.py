"""Tell text that is only written, printed or searched for from text that is executed.

`git commit -m "remove rm -rf"` does not delete anything, but a plain search over the
command line cannot know that. split() returns the command with such text taken out.

When a construct is unclear nothing is taken out, so the rules see all of it: a doubt
costs a false block, never a missed one.
"""
from __future__ import annotations

import re

_HEREDOC = re.compile(r"(?<!<)<<(?!<)-?[ \t]*(['\"]?)(\w+)\1([^\n]*)\n"
                      r"(.*?)(?:\n|(?<=\n))[ \t]*\2[ \t]*(?=[\r\n)]|$)", re.S)
_INTERPRETER = re.compile(r"^(?:python[\d.]*w?|py|node|deno|bun|perl|ruby)$")
_SHELL_WORD = re.compile(r"(?i)\b(?:ba|z|da|k)?sh\b|\b(?:source|eval|pwsh|powershell|cmd|iex|invoke-expression)\b"
                         r"|(?:^|[\s;&|])\.\s")
_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl")
_DOC_EXT = (".md", ".txt", ".json", ".html", ".css", ".csv", ".yml", ".yaml", ".xml", ".toml")
_PIPE_TARGETS = re.compile(r"^(?:(?:ba|z|da|k)?sh|xargs|parallel|sudo|env|iex|invoke-expression|cmd|powershell|pwsh"
                           r"|python[\d.]*w?|py|node|deno|bun|perl|ruby|ssh|foreach-object|%|&|tee)$")
_PRINT = {"echo", "printf", "write-host", "write-output"}
_GREP = {"grep", "egrep", "fgrep", "rg"}
_SEARCH = _GREP | {"findstr", "select-string", "sls"}
_QUIET_REDIRECT = re.compile(r"(?i)[\d&]?>&\d|[\d&]?>\s*(?:/dev/null|nul\b|\$null)")
_IGNORE_FILE = re.compile(r">>?\s*(?:[\w./\\-]*[/\\])?\.(?:git|docker|npm|eslint|prettier)ignore\s*$")
_GIT_TEXT = re.compile(r"^\s*(?:git(?:\.exe)?\s+(?:-C\s+[^\s'\"]+\s+)?(?:commit|tag|merge|notes)"
                       r"|gh(?:\.exe)?\s+(?:pr|issue|release))\b")
# A quoted value without anything a shell would expand
_VALUE = r"(?:'[^']*'|\"(?:[^\"`\\$]|\\(?!\")|\$(?!\())*\")"
_GIT_VALUE = re.compile(r"(\s(?:-[a-zA-Z]*m|--message|--body|--title|--notes|-b|-t|-n)(?:\s+|=))" + _VALUE)
_EXCLUDE = re.compile(r"--exclude(?:-dir)?=(?:\"[^\"$`]*\"|'[^']*'|[^\s$`\"']+)")
_PLAIN_GREP_OPTS = re.compile(r"^-(?:[rRnilhcovwEFPIsLqazH]+|[ABCm]\d+)$|^--(?:exclude|include|color)[\w-]*=\S*$")


def _name(word: str) -> str:
    base = re.split(r"[\\/]", word.strip("\"'"))[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _segments(text: str):
    """[(start, end, separator before)] split outside quotes, or None when unclear."""
    out, start, sep, quote, i = [], 0, "", "", 0
    while i < len(text):
        c, prev = text[i], text[i - 1] if i else "\n"
        if quote:
            if c == quote:
                if c == '"' and prev in "\\`":
                    return None  # bash and PowerShell disagree about where this ends
                quote = ""
        elif c in "'\"":
            if prev in "\\`":
                return None
            quote = c
        elif c == "#" and prev in " \t\n;":
            return None  # a comment may hold unpaired quotes
        elif c == "&" and (prev == ">" or text[i + 1:i + 2] == ">"):
            pass  # 2>&1
        elif c in ";&|\n":
            out.append((start, i, sep))
            start, sep = i + 1, "|" if c == "|" and prev != "|" and text[i + 1:i + 2] != "|" else c
        i += 1
    if quote:
        return None
    out.append((start, len(text), sep))
    return out


def _unquoted(seg: str) -> str:
    return re.sub(r"'[^']*'|\"[^\"]*\"", "Q", seg)


def _drop_pattern(words: list[str]) -> list[str]:
    """grep words without the search pattern, when it is certain which word that is."""
    for i, w in enumerate(words[1:], 1):
        if w.startswith("-") and w != "-":
            if not _PLAIN_GREP_OPTS.match(w):
                return words
        else:
            return words[:i] + words[i + 1:]
    return words


def _heredoc_kind(cmd: str, m: re.Match) -> str:
    """'data' (only text), 'code' (given to python/node/...) or 'active' (anything else)."""
    head = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()]
    quoted, tail, body = m.group(1), m.group(3), m.group(4)
    if not quoted and ("$(" in body or "`" in body):
        return "active"
    if "|" in tail or "<" in tail or ">(" in head + tail or "#" in head or "`" in head:
        return "active"
    sub = re.search(r"\"?\$\(\s*cat\s*$", head)
    outer = head[:sub.start()] if sub else head
    if outer.count('"') % 2 or outer.count("'") % 2:
        return "active"
    seg = re.split(r"[;&|({]", outer)[-1].strip()
    if _GIT_TEXT.match(seg):
        return "data"
    words = seg.split()
    if sub or not words:
        return "active"
    name = _name(words[0])
    if _INTERPRETER.match(name):
        return "code"
    if name not in ("cat", "tee"):
        return "active"
    files = re.findall(r">>?\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]+)", seg + " " + tail)
    if name == "tee":
        files += [w for w in words[1:] if not w.startswith("-")]
    # A file that is written here and used again further on may be run there.
    rest = cmd[:m.start() - len(head)] + "\n" + re.sub(r"^[^;&]*", "", tail) + "\n" + cmd[m.end():]
    kind = "data"
    for f in files:
        base = re.split(r"[\\/]", f.strip("\"'"))[-1]
        if not base or "$" in f:
            return "active"
        if base not in rest and "*" not in rest:
            continue
        ext = base[base.rfind("."):].lower() if "." in base else ""
        if ext not in _CODE_EXT + _DOC_EXT or _SHELL_WORD.search(rest):
            return "active"
        if ext in _CODE_EXT:
            kind = "code"
    return kind


def split(cmd: str) -> tuple[str, str, str]:
    """(text for the command rules, text for the secret-path rule, script code)."""
    code: list[str] = []
    out, pos = [], 0
    for m in _HEREDOC.finditer(cmd) if cmd.count("<<") <= 100 else ():
        kind = _heredoc_kind(cmd, m)
        if kind == "active":
            continue
        if kind == "code":
            code.append(m.group(4))
        out.append(cmd[pos:m.start()] + " HEREDOC" + m.group(3))
        pos = m.end()
    text = "".join(out) + cmd[pos:]
    rules_text, path_text = _mask_segments(text)
    return rules_text, _EXCLUDE.sub("", path_text), "\n".join(code)


def _mask_segments(text: str) -> tuple[str, str]:
    segs = _segments(text)
    if segs is None:
        return text, text
    for start, end, sep in segs:
        first = text[start:end].split()
        if sep == "|" and first and _PIPE_TARGETS.match(_name(first[0].lstrip("({&"))):
            return text, text  # printed text may be executed after all
    a, b = [], []
    for i, (start, end, sep) in enumerate(segs):
        seg = text[start:end]
        piped = i + 1 < len(segs) and segs[i + 1][2] == "|"
        x, y = _mask_one(seg, piped)
        a.append((text[start - 1] if start else "") + x)
        b.append((text[start - 1] if start else "") + y)
    return "".join(a), "".join(b)


def _mask_one(seg: str, piped: bool) -> tuple[str, str]:
    words = seg.split()
    if not words:
        return seg, seg
    if _GIT_TEXT.match(seg):
        seg = _GIT_VALUE.sub(r"\1MESSAGE", seg)
        return seg, seg
    name = _name(words[0])
    if name not in _PRINT and name not in _SEARCH:
        return seg, seg
    plain = _QUIET_REDIRECT.sub("", _unquoted(seg))
    if "$(" in seg or "`" in seg or "(" in plain or "<" in plain:
        return seg, seg
    if name in _PRINT:
        if piped or (">" in plain and not _IGNORE_FILE.search(plain)):
            return seg, seg
        return "PRINT", "PRINT"
    if ">" in plain or "--pre" in seg:
        return seg, seg
    if name in _GREP:
        tokens = re.findall(r"(?:[^\s'\"]|'[^']*'|\"[^\"]*\")+", seg)
        return "SEARCH", " ".join(_drop_pattern(tokens))
    return "SEARCH", seg


def split_process(argv: list[str], cmdline: str) -> tuple[str, str, str]:
    """Like split() for a running program, whose arguments no shell will read again."""
    name = _name(argv[0]) if argv else ""
    if name in _GREP and not any(a.startswith("--pre") for a in argv):
        return "SEARCH", _EXCLUDE.sub("", " ".join(_drop_pattern(argv))), ""
    if name in ("git", "gh") and _GIT_TEXT.match(" ".join([name] + argv[1:])):
        words, skip = [], False
        for a in argv:
            if not skip:
                words.append(a)
            skip = not skip and bool(re.match(r"^(?:-[a-zA-Z]*m|--message|--body|--title|--notes)$", a))
        text = " ".join(w for w in words if not re.match(r"^(?:--message|--body|--title|--notes)=", w))
        return text, text, ""
    if re.match(r"^(?:ba|z|da)?sh$", name) and len(argv) == 3 and re.match(r"^-[a-z]*c$", argv[1]):
        return split(argv[2])
    return cmdline, cmdline, ""
