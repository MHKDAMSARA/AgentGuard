# One folder, two programs: ag.exe (console, also the Claude Code hook) and
# AgentGuard.exe (no console: app window and background guard).
# A folder instead of a single .exe, because the hook starts on every tool call.
import os
ROOT = os.path.dirname(SPECPATH)
datas = [(os.path.join(ROOT, "agwin", "assets"), "agwin/assets"),
         (os.path.join(ROOT, os.pardir, "LICENSE"), "."),
         (os.path.join(ROOT, "agwin", "tray.ps1"), "agwin"),
         (os.path.join(ROOT, "integrations"), "integrations")]


def program(script, name, console):
    a = Analysis([script], pathex=[ROOT], datas=datas, hiddenimports=["webview"])
    return a, EXE(PYZ(a.pure), a.scripts, [], exclude_binaries=True, name=name, console=console, upx=False,
                  icon=os.path.join(SPECPATH, "agentguard.ico"))


a1, cli = program(os.path.join(ROOT, "ag.py"), "ag", True)
a2, app = program(os.path.join(SPECPATH, "app_main.py"), "AgentGuard", False)
COLLECT(cli, a1.binaries, a1.datas, app, a2.binaries, a2.datas, name="AgentGuard", upx=False)
