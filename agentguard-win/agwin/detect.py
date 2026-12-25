"""Recognise AI agents that run inside a general program such as node.exe or python.exe.

Only the script or module being run counts. An agent name somewhere else in the command
line (a folder, a model name, a prompt) does not make a program an agent.
"""
from __future__ import annotations

import os
import re

HOST_RE = re.compile(r"^(node|bun|deno|python[\d.]*w?|pyw?)(\.exe)?$")
# npm packages of the agents, matched as whole names
AGENT_PACKAGES = {
    "@anthropic-ai/claude-code", "@openai/codex", "opencode-ai", "@google/gemini-cli",
    "@qwen-code/qwen-code", "@github/copilot", "@sourcegraph/amp", "@charmland/crush",
    "@factory/cli", "cline",
}
# script or python module names, matched as whole names
AGENT_SCRIPTS = {
    "claude", "claude-code", "codex", "opencode", "aider", "goose", "gemini", "qwen",
    "crush", "droid", "amp", "copilot", "cursor-agent", "openhands", "cline", "roo-code", "kiro",
}
_INLINE_CODE = {"-c", "-e", "--eval", "-p", "--print"}
_TAKES_VALUE = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-x", "-w"}


def hosted_agent(argv: list[str]) -> bool:
    """True when node/python/bun/deno is running a known agent."""
    if not argv or not HOST_RE.match(re.split(r"[\\/]", argv[0])[-1].lower()):
        return False
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "-m":
            module = argv[i + 1].lower() if i + 1 < len(argv) else ""
            return module.split(".")[0] in AGENT_SCRIPTS
        if arg in _INLINE_CODE:
            return False
        if arg.lower() in _TAKES_VALUE:
            i += 2
        elif arg.startswith("-") or arg == "run":  # "bun run x", "deno run x"
            i += 1
        else:
            return _is_agent_script(arg)
    return False


def _is_agent_script(script: str) -> bool:
    parts = script.lower().replace("\\", "/").split("/")
    if "node_modules" in parts:
        last = len(parts) - 1 - parts[::-1].index("node_modules")
        rest = parts[last + 1:]
        size = 2 if rest and rest[0].startswith("@") else 1
        return "/".join(rest[:size]) in AGENT_PACKAGES
    stem = re.sub(r"(-script)?\.(js|mjs|cjs|ts|py|pyw|exe)$", "", parts[-1])
    return stem in AGENT_SCRIPTS


def split_cmdline(cmd: str) -> list[str]:
    """Split a command line the way the operating system does."""
    if not cmd.strip():
        return []
    if os.name != "nt":
        import shlex
        return shlex.split(cmd)
    import ctypes
    split = ctypes.WinDLL("shell32").CommandLineToArgvW
    split.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
    split.restype = ctypes.POINTER(ctypes.c_wchar_p)
    count = ctypes.c_int()
    out = split(cmd, ctypes.byref(count))
    if not out:
        return []
    try:
        return [out[i] for i in range(count.value)]
    finally:
        free = ctypes.WinDLL("kernel32").LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(ctypes.cast(out, ctypes.c_void_p))
