import sys

from agwin.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:] or ["app"]))
