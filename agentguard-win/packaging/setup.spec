import os
ROOT = os.path.dirname(SPECPATH)
a = Analysis([os.path.join(ROOT, "setup_agentguard.py")],
             datas=[(os.path.join(ROOT, "dist", "AgentGuard"), "payload"),
                    (os.path.join(SPECPATH, "agentguard.ico"), "."),
                    (os.path.join(ROOT, "agwin", "assets", "shield-*.png"), ".")])
EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, [], name="AgentGuardSetup", console=False, upx=False,
    icon=os.path.join(SPECPATH, "agentguard.ico"))
