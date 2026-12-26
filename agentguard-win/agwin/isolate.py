"""ag isolate: run the AI agent under a separate local Windows user (agagent).

`ag isolate setup` (once) copies what that user needs out of your profile:
  C:\\AgentGuard        this tool            (read-only for agagent)
  C:\\AgentGuard\\tools  claude.exe, if found (read-only for agagent)
  C:\\Python3xx         this Python          (read-only for agagent)
`ag isolate run --project DIR -- <agent ...>` then keeps the guard (monitor, log,
snapshot, dashboard) in YOUR account and starts only the agent as agagent, in its own
window. agagent cannot open the guard process, its log or the snapshot.

Honest limits: both use the same desktop, so a hostile program could still send fake
keystrokes to your windows, and work handed to a Windows service (scheduled task, WMI)
leaves the guard's job. A VM is the stronger boundary.
"""
from __future__ import annotations

import getpass
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import tools

USER = "agagent"
HERE = Path(__file__).resolve().parent.parent
INSTALL = Path("C:/AgentGuard")
TOOLS = INSTALL / "tools"
PYDIR = Path("C:/Python%d%d" % sys.version_info[:2])
MARKER = ".agentguard-copy"

# build output, session logs and test leftovers do not belong in the shared copy
SKIP_TOOL = {"__pycache__", ".git", ".pybuild", ".demo-state", ".tmp", ".tmp-tests",
             "dist", "work"}
SKIP_PY = {"__pycache__"}


def _run(args, timeout=30):
    if not os.path.isabs(args[0]):  # a program of Windows itself
        args = [tools.system(args[0]), *args[1:]]
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def user_exists(user: str = USER) -> bool:
    r = _run(["net", "user", user])
    return bool(r and r.returncode == 0)


def acl_denied(path: Path, user: str = USER) -> bool:
    r = _run(["icacls", str(path)])
    if not r:
        return False
    for line in r.stdout.splitlines():
        low = line.lower()
        if user in low and ("deny" in low or "(n)" in low):
            return True
    return False


def copy_tree(src: Path, dst: Path, skip: set[str]) -> int:
    """Copy src into dst, skipping files that are already identical. Returns files copied."""
    copied = 0
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip]
        out = dst / Path(root).relative_to(src)
        out.mkdir(parents=True, exist_ok=True)
        for name in files:
            copied += copy_file(Path(root) / name, out / name)
    return copied


def copy_file(src: Path, dst: Path) -> bool:
    s = src.stat()
    if dst.exists():
        d = dst.stat()
        if d.st_size == s.st_size and abs(d.st_mtime - s.st_mtime) < 2:
            return False
    shutil.copy2(src, dst)
    return True


def lock_down(path: Path) -> None:
    """You/SYSTEM/Administrators: full. agagent: read + execute. Nobody else.

    Without this, folders made in C:\\ inherit Modify for all signed-in users, so
    the agent could rewrite the guard.
    """
    me = "%s\\%s" % (os.environ["USERDOMAIN"], os.environ["USERNAME"])
    r = _run(["icacls", str(path), "/inheritance:r", "/grant:r",
              me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
              USER + ":(OI)(CI)RX"], timeout=600)
    if r is None or r.returncode != 0:
        raise OSError("could not set permissions on %s: %s" % (
            path, (r.stderr or r.stdout).strip() if r else "icacls failed"))


# Everything except reading attributes: tools running in an allowed project still
# need to stat its parent folders.
BLOCK_RIGHTS = "(RD,WD,AD,REA,WEA,X,DC,WA,DE,WDAC,WO)"


def _icacls_tree(folder: Path, *args: str) -> int:
    """Apply to every object (files can have inheritance switched off). Returns exit code."""
    # \\?\ keeps names that end in a space working; /L leaves link targets alone.
    r = _run(["icacls", "\\\\?\\" + str(folder), *args, "/T", "/C", "/Q", "/L"], timeout=3600)
    if r is None:
        print("icacls did not finish")
        return 1
    for line in r.stdout.splitlines():
        if line.strip():
            print("  " + line)
    errors = [x.replace("\\\\?\\", "") for x in r.stderr.splitlines() if x.strip()]
    for line in errors[:10]:
        print("  " + line)
    if len(errors) > 10:
        print("  ... and %d more" % (len(errors) - 10))
    # With /C icacls exits 0 even when files failed.
    return r.returncode or (1 if errors else 0)


def set_access(folder, allow: bool) -> int:
    """Block agagent from a folder tree, or let it work in one (Modify)."""
    from .runner import validate_project
    try:
        folder = validate_project(folder)
    except ValueError as exc:
        print("error: %s" % exc)
        return 1
    print("%s %s: %s" % ("allowing" if allow else "blocking", USER, folder))
    rc = _icacls_tree(folder, "/remove", USER)
    verb, rights = ("/grant", "M") if allow else ("/deny", BLOCK_RIGHTS)
    # Second pass without (OI)(CI): icacls reports success for files with inheritance
    # switched off, but silently ignores an inheritable rule on them.
    for flags in ("(OI)(CI)", ""):
        rc = _icacls_tree(folder, verb, USER + ":" + flags + rights) or rc
    if rc:
        print("NOT COMPLETE: some items were not changed. Run the same command in an ADMIN PowerShell.")
    else:
        print("done")
    return rc


def find_claude() -> Path | None:
    """claude.exe from PATH, the native installer, or the newest VS Code extension."""
    found = tools.find("claude.exe")
    if found:
        return Path(found)
    native = Path.home() / ".local" / "bin" / "claude.exe"
    if native.exists():
        return native
    hits = (Path.home() / ".vscode" / "extensions").glob(
        "anthropic.claude-code-*/resources/native-binary/claude.exe")
    return max(hits, key=lambda p: p.stat().st_mtime, default=None)


def setup() -> int:
    if os.name != "nt" or getattr(sys, "frozen", False):
        print("ag isolate setup must be run with python ag.py on Windows")
        return 1
    if HERE == INSTALL.resolve():
        print("run setup from the original folder, not from %s" % INSTALL)
        return 1
    if not user_exists():
        print("user '%s' does not exist. In an ADMIN PowerShell: net user %s * /add" % (USER, USER))
        return 1
    try:
        # Permissions first, so the copied files inherit them.
        INSTALL.mkdir(exist_ok=True)
        lock_down(INSTALL)
        print("copying AgentGuard -> %s" % INSTALL)
        print("  %d file(s) updated" % copy_tree(HERE, INSTALL, SKIP_TOOL))

        ours = PYDIR / MARKER
        if PYDIR.exists() and any(PYDIR.iterdir()) and not ours.exists():
            print("%s already exists and was not made by setup; leaving it as it is" % PYDIR)
        else:
            PYDIR.mkdir(exist_ok=True)
            lock_down(PYDIR)
            ours.write_text("created by ag isolate setup\n", encoding="utf-8")
            print("copying Python -> %s (first time takes a while)" % PYDIR)
            print("  %d file(s) updated" % copy_tree(Path(sys.base_prefix), PYDIR, SKIP_PY))

        claude = find_claude()
        if claude:
            TOOLS.mkdir(exist_ok=True)
            print("copying claude.exe -> %s" % TOOLS)
            copy_file(claude, TOOLS / "claude.exe")
        else:
            print("claude.exe not found; install your agent while signed in as %s" % USER)
    except OSError as exc:
        print("setup failed: %s" % exc)
        return 1
    r = _run([str(PYDIR / "python.exe"), str(INSTALL / "ag.py"), "version"])
    if r is None or r.returncode != 0:
        print("setup failed: the copy does not start: %s" % (r.stderr.strip() if r else ""))
        return 1
    print("OK: %s" % r.stdout.strip())
    print("Next: python ag.py isolate run --project D:\\path\\to\\app -- claude")
    return 0


def print_status() -> int:
    print("AgentGuard-W isolate (separate low-privilege user)")
    print("  user '%s': %s" % (USER, "exists" if user_exists() else "MISSING"))
    for p in (INSTALL / "ag.py", PYDIR / "python.exe", TOOLS / "claude.exe"):
        print("  %s : %s" % (p, "ok" if p.exists() else "MISSING"))
    for name in (".ssh", ".aws"):
        p = Path.home() / name
        if p.exists():
            print("  %s : %s" % (p, "deny ACL for %s present" % USER if acl_denied(p)
                                 else "no deny ACL for %s yet" % USER))
        else:
            print("  %s : (not found)" % p)
    print("")
    print("One-time setup, if anything is missing:")
    print("  net user %s * /add      (ADMIN PowerShell; only if the user is missing)" % USER)
    for name in (".ssh", ".aws"):
        print('  icacls "%s" /deny "%s:(OI)(CI)F"' % (Path.home() / name, USER))
    print("  python ag.py isolate setup")
    print("")
    print("Then: python ag.py isolate run --project D:\\path\\to\\app -- claude")
    return 0


def agent_argv(project, command: list[str], sid: str, gate_url: str, guard_sid: str) -> list[str]:
    return [str(PYDIR / "python.exe"), str(INSTALL / "ag.py"), "isolate", "agent",
            "--project", str(project), sid, gate_url or "-", guard_sid, "--"] + list(command)


def is_blocked(folder: Path) -> bool:
    """True when the first rule for agagent on this folder is a deny (Windows order)."""
    r = _run(["icacls", str(folder)])
    for line in (r.stdout.lower().splitlines() if r else []):
        if "\\" + USER + ":" in line:
            return "(deny)" in line or "(n)" in line
    return False


def copy_is_current() -> bool:
    src = HERE / "agwin"
    return all((INSTALL / "agwin" / p.name).exists()
               and (INSTALL / "agwin" / p.name).read_bytes() == p.read_bytes()
               for p in src.glob("*.py"))


def ask_password() -> str | None:
    from . import aslogon
    if not sys.stdin or not sys.stdin.isatty():
        print("run this in a PowerShell window: the %s password has to be typed there" % USER)
        return None
    print("This is the password you chose for the Windows user '%s', not your own." % USER)
    print("Forgotten? Set a new one in an ADMIN PowerShell: net user %s *" % USER)
    for _ in range(3):
        password = getpass.getpass("Password for %s (nothing is shown while typing): " % USER)
        code = aslogon.check_password(USER, password)
        if code == 0:
            return password
        print("  " + aslogon.LOGON_ERRORS.get(code, "sign-in failed (error %d)" % code))
        if code != 1326:
            return None
    return None


def run_agent(project, command, password: str | None = None) -> int:
    """Guard here, in your account; only the agent runs as agagent."""
    from . import aslogon, claude_hook, runner, state
    if not user_exists():
        print("isolate user '%s' does not exist. Run: python ag.py isolate init" % USER)
        return 1
    if not (INSTALL / "ag.py").exists() or not (PYDIR / "python.exe").exists():
        print("not set up yet. Run: python ag.py isolate setup")
        return 1
    if not copy_is_current():
        print("AgentGuard changed since the last setup; updating the copy")
        if setup() != 0:
            return 1
    try:
        project = runner.validate_project(project)
    except ValueError as exc:
        print("error: %s" % exc)
        return 1
    if is_blocked(project):
        print("%s is blocked for %s. To let the agent work there, run:" % (project, USER))
        print('  python ag.py isolate allow --project "%s"' % project)
        return 1
    password = password or ask_password()
    if password is None:
        return 1

    hook_files = []

    def spawn(cmd, proj, sid, gate_url):
        if gate_url and claude_hook.is_claude(cmd):
            # Kept in C:\AgentGuard: agagent can read it but not change it.
            f = INSTALL / "hooks" / (sid + ".json")
            hook_files.append(f)
            state.write_json(f, claude_hook.settings(
                [str(PYDIR / "python.exe"), "-E", "-s", str(INSTALL / "agwin" / "claude_hook.py")], gate_url))
            cmd = claude_hook.hook_command(cmd, f)
        return aslogon.UserProcess(
            USER, password, agent_argv(proj, cmd, sid, gate_url, aslogon.current_sid()), str(INSTALL))

    print("The agent opens in its own window. Keep THIS window open: closing it stops the agent.")
    try:
        result = runner.run_session(project, command, spawn=spawn)
    except ValueError as exc:
        print("error: %s" % exc)
        return 1
    finally:
        for f in hook_files:
            f.unlink(missing_ok=True)
    return int(result.get("exit_code") or 0)


def session_problem(project: Path, command: list[str]) -> str | None:
    """Why the current user cannot run this agent, or None."""
    who = os.environ.get("USERNAME", "?")
    try:
        with tempfile.TemporaryFile(dir=project):
            pass
    except OSError as exc:
        return ("%s cannot write to %s (%s)\nFrom your own account run: "
                "python ag.py isolate allow --project \"%s\"" % (who, project, exc, project))
    if shutil.which(command[0]) is None:
        return "'%s' was not found for user %s. Put it in %s or install it as that user." % (
            command[0], who, TOOLS)
    return None


def agent(project, sid: str, gate_url: str, guard_sid: str, command) -> int:
    """Runs as agagent, in the agent's window: start the agent and wait for it."""
    from . import aslogon, runner
    os.environ["PATH"] = os.pathsep.join(
        [str(TOOLS), str(INSTALL / "bin"), str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    os.environ["AG_SESSION"] = sid
    os.environ["AG_PROJECT"] = str(project)
    if gate_url != "-":
        os.environ["AG_GATE_URL"] = gate_url
    rc = 1
    try:
        aslogon.let_guard_see_children(guard_sid)
        problem = session_problem(Path(project), command)
        if problem:
            print("cannot start: " + problem)
        else:
            rc = subprocess.call(runner._prepare_command(command), cwd=str(project))
    except KeyboardInterrupt:
        return 1
    except Exception as exc:
        print("error: %s" % exc)
    if rc != 0:
        try:
            input("Agent ended with code %s. Press Enter to close this window..." % rc)
        except (EOFError, KeyboardInterrupt):
            pass
    return rc
