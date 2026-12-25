#!/usr/bin/env python3
"""Entry point: python ag.py <command> ...  (or use ag.cmd)"""
import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["claude-hook"]:  # runs on every tool call: skip loading the rest
        from agwin.claude_hook import main as hook
        raise SystemExit(hook(sys.argv[2:]))
    from agwin.cli import main
    raise SystemExit(main())
