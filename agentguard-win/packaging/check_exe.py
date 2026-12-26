"""Check a built AgentGuard folder: python packaging/check_exe.py [dist/AgentGuard]

Starts a monitor-only guard from a copy, with its own state folder, and asks it about a few
commands the way Claude Code does. Nothing is executed. Exit code 0 when every answer is right.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agwin.state import VERSION  # noqa: E402

CASES = [
    ("ask", "bash clean.sh"), ("allow", "cat clean.sh"), ("block", "a=rm; $a -rf x"),
    ("block", "powershell -enc UgBlAG0AbwB2AGUALQBJAHQAZQBtACAAeAAgAC0AUgBlAGMAdQByAHMAZQA="),
    ("allow", 'git commit -m "drop rm -rf from docs"'),
    ("allow", 'grep -rn "rm -rf" src'),
    ("ask", "python - <<'EOF'\nprint('rm -rf x')\nEOF"),
    ("block", "rm -rf build"), ("block", "ag.exe pause"), ("block", "echo $(cat .env)"),
]


def main() -> int:
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "AgentGuard"
    work = Path(tempfile.mkdtemp(prefix="agentguard-check-"))
    shutil.copytree(source, work / "app")
    home, ag = work / "home", str(work / "app" / "ag.exe")
    env = dict(os.environ, AG_HOME=str(home))
    version = subprocess.run([ag, "--version"], capture_output=True, text=True, env=env).stdout.strip()
    print(version)
    wrong = 0 if VERSION in version else 1
    guard = subprocess.Popen([ag, "guard", "--quiet", "--monitor-only", "--port", "18799"], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            if (home / "active.json").exists() or guard.poll() is not None:
                break
            time.sleep(0.5)
        (work / "clean.sh").write_text("a=rm\n$a -rf build\n")
        for want, command in CASES:
            p = subprocess.run([ag, "claude-hook", "--device", str(home)], env=env, capture_output=True, text=True,
                               input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(work)}))
            got = ("block" if p.returncode == 2 else "error" if p.returncode
                   else "ask" if '"ask"' in p.stdout else "allow")
            wrong += got != want
            print("ok " if got == want else "BAD", got, repr(command))
        if guard.poll() is not None:
            print("BAD the guard ended by itself, exit code %s" % guard.returncode)
            wrong += 1
    finally:
        guard.kill()
        guard.wait()
    print("%d wrong" % wrong)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
