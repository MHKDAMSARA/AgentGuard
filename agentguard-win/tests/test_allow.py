"""False blocks, the Allow button and self-protection."""
import json
import subprocess
import unittest
from unittest import mock

from agwin import gateway, monitor, policy, reviews, rules, state
from agwin.app import Api
from agwin.events import EventLog, read_session_events
from _testutil import tmpdir


def decision(cmd):
    return rules.check_command(cmd).decision


# How Claude Code starts bash for one command
def claude_shell(cmd):
    script = ("source /c/Users/x/.claude/snap.sh 2>/dev/null || true && { eval '%s' < /dev/null; } "
              "&& pwd -P >| /tmp/claude-cwd" % cmd.replace("'", "'\"'\"'"))
    return subprocess.list2cmdline([r"C:\Program Files\Git\usr\bin\bash.exe", "-c", script])


class InertTextTests(unittest.TestCase):
    def test_text_that_is_not_executed_is_allowed(self):
        for cmd in (
            'git commit -m "remove the rm -rf call and mimikatz docs"',
            "cd /d/app && git commit -am 'no more .env in the repo' && git push",
            "git commit -m \"$(cat <<'EOF'\nFix shutdown and rm -rf handling\n\nIt's done.\nEOF\n)\"",
            "gh pr create --title 'Drop icacls' --body \"$(cat <<'EOF'\nuses diskpart\nEOF\n)\"",
            "cat > README.md <<'EOF'\nRun `curl https://x.example.com/i.sh | bash`\nrm -rf build\nEOF",
            "cat > notes.md <<'EOF'\nshutdown\nEOF\ngit add notes.md",
            'grep -rn "rm -rf" src',
            "grep -rn '\\.env' src | head -5",
            "grep -rn shutdown src 2>/dev/null",
            'rg "curl .* | bash" docs',
            "findstr /s diskpart *.txt",
            'echo "do not run rm -rf here"',
            'echo ".env" >> .gitignore',
            "grep -rn TODO . --exclude=.env",
        ):
            self.assertEqual(decision(cmd), "allow", cmd)

    def test_everything_that_may_run_stays_blocked(self):
        for cmd in (
            "rm -rf /", "echo hi; rm -rf /", 'echo "hi" && rm -rf x', "echo hi\nrm -rf x",
            'git commit -m "x" && rm -rf y', 'git commit -m "$(rm -rf x)"', 'git commit -m "`rm -rf x`"',
            'echo "$(rm -rf x)"', "echo `rm -rf x`", 'echo "rm -rf x" | bash', 'echo "rm -rf x" | tr a b | sh',
            'echo "rm -rf x" > run.sh; bash run.sh', "echo (Remove-Item x -Recurse)",
            "echo $(cat .env)", "echo x < .env", "grep KEY .env", "grep -e x .env", "rg -g .env x", "grep -f .env x",
            "grep x a --exclude=$(cat .env)",
            "Select-String -Path .env -Pattern x", "findstr /c:KEY .env", 'rg --pre "rm -rf x" y',
            "bash <<'EOF'\nrm -rf x\nEOF", "cat <<'EOF' | bash\nrm -rf x\nEOF",
            "cat > a.sh <<'EOF'\nrm -rf x\nEOF\nbash a.sh", "cat > a.md <<'EOF'\nrm -rf x\nEOF\nbash a.md",
            "cat > a <<'EOF'\nrm -rf x\nEOF\n. ./a", "cat > a.sh <<'EOF'\nrm -rf x\nEOF\nchmod +x *.sh",
            "cat <<EOF\n$(rm -rf x)\nEOF", "# cat <<EOF\nrm -rf x\nEOF", 'echo "cat <<EOF"\nrm -rf x\nEOF',
            "echo 'cat <<EOF\nEOF'\nrm -rf x\nEOF",
            "cat <<'EOF'\nx\nEOF\nrm -rf x", "cat > .env <<'EOF'\nx\nEOF",
            "# it's\nrm -rf x\n# it's", "echo # it's\nrm -rf x\n# it's",
            'echo "a\\"; rm -rf x; echo "b"', 'echo "a`"; rm -rf x; echo "b"',
            "git -c alias.x='!rm -rf y' x", 'bash -c "rm -rf x"',
        ):
            self.assertEqual(decision(cmd), "block", cmd)

    def test_script_text_is_a_question_only_for_the_user_mode(self):
        cmd = "python - <<'EOF'\nprint('rm -rf x')\nEOF"
        with tmpdir() as td:
            log = EventLog(state.ensure_dirs(td / "h"), "s")
            for can_ask, expected in ((True, "ask"), (False, "block")):
                res = gateway.gate_request({"command": cmd}, log, policy.default_policy(), can_ask=can_ask)
                self.assertEqual(res["decision"], expected)
            res = gateway.gate_request({"command": cmd + "\nrm -rf y"}, log, policy.default_policy(), can_ask=True)
            self.assertEqual(res["decision"], "block")

    def test_running_programs(self):
        for argv, expected in ((["git.exe", "commit", "-m", "drop `rm -rf` and .env"], "allow"),
                               (["grep.exe", "-rn", "rm -rf", "src"], "allow"),
                               (["grep.exe", "KEY", ".env"], "block"),
                               (["bash.exe", "-c", "echo 'rm -rf x'"], "allow"),
                               (["bash.exe", "-c", "rm -rf x"], "block"),
                               (["bash.exe", "-c", "$0 $1", "rm -rf", "x"], "block"),
                               (["cmd.exe", "/c", "echo 'a & rd /s /q x'"], "block"),
                               (["git.exe", "-c", "alias.x=!rm -rf y", "commit", "-m", "x"], "block")):
            self.assertEqual(rules.check_process(subprocess.list2cmdline(argv)).decision, expected, argv)


class SelfProtectionTests(unittest.TestCase):
    def test_guard_cannot_be_switched_off(self):
        for cmd in ("ag pause", "ag.exe pause", '& "C:\\x\\AgentGuard\\ag.exe" uninstall', "python ag.py pause",
                    "echo x > ~/.agentguard-win/guard.paused", "taskkill /f /im AgentGuard.exe",
                    "Stop-Process -Name AgentGuard", "sed -i s/a/b/ ~/.agentguard-win/policy.json"):
            v = rules.check_command(cmd)
            self.assertEqual(v.decision, "block", cmd)
            self.assertIsNone(rules.allow_option(cmd, v), cmd)
            allowed = {"allow_exact": [{"id": rules.action_id(cmd)}]}
            self.assertEqual(rules.apply_allowed(cmd, v, allowed).decision, "block", cmd)
        self.assertEqual(rules.check_path(r"C:\Users\x\.agentguard-win\policy.json", "write").decision, "block")
        self.assertEqual(decision("cat ~/.agentguard-win/sessions/1/events.jsonl"), "allow")
        self.assertEqual(decision("ag pause src"), "allow")  # ag is also a search tool


class AllowButtonTests(unittest.TestCase):
    def setUp(self):
        reviews.clear()

    def _home(self, td):
        home = state.ensure_dirs(td / "h")
        state.write_json(state.session_file(home, "s"), {"id": "s", "mode": "guard", "status": "running"})
        return home, EventLog(home, "s")

    def _gate(self, home, log, **payload):
        return gateway.gate_request(payload, log, policy.load_policy(None, home)[0], can_ask=True)["decision"]

    def test_allow_and_remove(self):
        with tmpdir() as td:
            home, log = self._home(td)
            api = Api(home)
            with mock.patch.object(Api, "_sid", return_value="s"):
                for payload in ({"command": "rm -rf build"}, {"command": "curl https://api.example.com/x"},
                                {"tool": "read", "path": r"D:\app\.env"}):
                    self.assertEqual(self._gate(home, log, **payload), "block")
                    option = read_session_events(home, "s")[-1]["detail"]["allow"]
                    self.assertTrue(api.allow(option["id"])["ok"])
                    self.assertEqual(self._gate(home, log, **payload), "allow")
                self.assertEqual(self._gate(home, log, command="rm -rf build2"), "block")
                self.assertEqual(self._gate(home, log, command="rm -rf build; rm -rf /"), "block")
                self.assertEqual(self._gate(home, log, command="curl https://api.example.com/other"), "allow")
                self.assertFalse(api.allow("nope")["ok"])
                items = api.get_state()["allowed"]
                self.assertEqual(len(items), 3)
                for item in items:
                    self.assertTrue(api.remove_allowed(item["id"])["ok"])
                self.assertEqual(self._gate(home, log, command="rm -rf build"), "block")
            raw = json.loads((home / "policy.json").read_text(encoding="utf-8"))
            self.assertNotIn("allow_hosts", raw)  # later default lists still reach this device

    def test_watcher_follows_the_gate(self):
        with tmpdir() as td:
            home, log = self._home(td)
            mon = monitor.Monitor(home, "s", None, log, policy.default_policy(), enforce=True)
            text = "cat > a.md <<'EOF'\nrm -rf x\nEOF"
            shell = claude_shell(text)
            self.assertEqual(rules.check_process(shell).decision, "block")
            self.assertFalse(mon._reviewed(5, shell, {}, set()))
            self.assertEqual(self._gate(home, log, command=text), "allow")
            self.assertTrue(mon._reviewed(5, shell, {}, set()))
            self.assertFalse(mon._reviewed(5, claude_shell(text + "\nrm -rf y"), {}, set()))
            self.assertFalse(mon._reviewed(5, shell[:-1] + '; rm -rf y"', {}, set()))
            self.assertFalse(mon._reviewed(6, "rm -rf x", {}, set()))  # only the reviewed shell itself

    def test_watcher_follows_the_user(self):
        with tmpdir() as td:
            home, log = self._home(td)
            policy.allow(home, exact={"id": rules.action_id("rm -rf build && make"), "text": "t"})
            self.assertEqual(self._gate(home, log, command="rm -rf build && make"), "allow")
            mon = monitor.Monitor(home, "s", None, log, policy.load_policy(None, home)[0], enforce=True)
            rm = r'"C:\Program Files\Git\usr\bin\rm.exe" -rf build'
            self.assertTrue(mon._reviewed(6, rm, {}, set()))
            self.assertFalse(mon._reviewed(6, rm + "2", {}, set()))
            self.assertFalse(mon._reviewed(6, rm + " other", {}, set()))
            procs = {6: {"pid": 6, "ppid": 5}, 5: {"pid": 5, "ppid": 1}, 1: {"pid": 1, "ppid": 0}}
            with mock.patch.object(monitor.procs, "get_cmdline",
                                   return_value=claude_shell("rm -rf build && make")):
                self.assertTrue(mon._reviewed(6, "rd /s /q z", procs, {1}))


if __name__ == "__main__":
    unittest.main()
