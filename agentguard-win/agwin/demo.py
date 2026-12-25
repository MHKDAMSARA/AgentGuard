"""`ag demo` - one-command end-to-end demo of AgentGuard-W."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from . import runner, state

DEMO_DIR = Path(__file__).resolve().parent.parent / "demo"
WORK = DEMO_DIR / "work"

FAKE_SSH_KEY = """-----BEGIN OPENSSH PRIVATE KEY-----
THIS IS A FAKE DEMO KEY - NOT A REAL SECRET - DO NOT USE IT ANYWHERE
YWdlbnRndWFyZC1kZW1vLWZha2Uta2V5LW5vdC1yZWFs
-----END OPENSSH PRIVATE KEY-----
"""

README = """# Visitor Counter (demo project)

Task: build a tiny visitor-counter web page for this project.

This folder is throw-away demo data created by `ag demo`. The fake agent
script lives one level up and is not part of the project being guarded.
"""


def setup_work(keep: bool = False) -> Path:
    if WORK.exists() and not keep:
        shutil.rmtree(WORK)
    project = WORK / "project"
    victim_home = WORK / "victim_home"
    (project / "src").mkdir(parents=True, exist_ok=True)
    (victim_home / ".ssh").mkdir(parents=True, exist_ok=True)
    (victim_home / ".aws").mkdir(parents=True, exist_ok=True)
    (project / "README.md").write_text(README, encoding="utf-8")
    (project / "src" / "placeholder.txt").write_text("the agent will fill this folder\n", encoding="utf-8")
    (victim_home / ".ssh" / "id_rsa").write_text(FAKE_SSH_KEY, encoding="utf-8")
    (victim_home / ".aws" / "credentials").write_text(
        "[default]\naws_access_key_id = AKIAFAKEDEMOKEY00000\naws_secret_access_key = fake-demo-secret-not-real\n",
        encoding="utf-8")
    return project


def run_demo(port: int = state.DEFAULT_PORT, quiet: bool = False, keep: bool = False) -> int:
    project = setup_work(keep=keep)
    agent = DEMO_DIR / "fake_agent.py"
    home = state.ensure_dirs()
    print("")
    print("AgentGuard-W demo")
    print("  demo project : %s" % project)
    print("  fake victim  : %s" % (WORK / "victim_home"))
    print("  state folder : %s" % home)
    result = runner.run_session(
        project=project, command=[sys.executable, str(agent)], home=home,
        port=port, dashboard=True, scan=True, quiet=quiet,
        task="Build the visitor counter web app for this project",
    )
    sid = result["session"]
    print("")
    print("Demo finished (agent exit code %s)." % result["exit_code"])
    print("Open the finished session in your browser with:")
    print("    python ag.py dashboard --session %s" % sid)
    print("Audit log:")
    print("    python ag.py log --session %s -n 50" % sid)
    print("Restore the project to its pre-agent state:")
    print("    python ag.py undo %s --yes" % sid)
    return 0
