#!/usr/bin/env python3
import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["claude-hook"]:
        from agwin.claude_hook import main as hook
        raise SystemExit(hook(sys.argv[2:]))
    from agwin.cli import main
    raise SystemExit(main())
