"""AgentGuard.exe: same commands as ag.exe but without a console window. No arguments: open the app."""
import sys

from agwin.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:] or ["app"]))
