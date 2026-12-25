"""Scope-alert + trust-report tests (Windows only for the integration part)."""
import json
import sys
import unittest
from pathlib import Path

from agwin import runner, scanner, scope, state, trust
from agwin.events import read_session_events
from _testutil import tmpdir

SCOPE_AGENT = r'''
import subprocess, sys, time
outside = sys.argv[1]
cmd = 'Get-Content "' + outside + '"; Start-Sleep -Milliseconds 800'
subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd])
time.sleep(1.6)
'''


class ScopeUnitTests(unittest.TestCase):
    def test_outside_scope_path_flagged(self):
        project = Path(r"D:\work\app")
        findings = scope.scope_findings(r'type C:\Users\me\Documents\salary.xlsx', project, [project])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "out_of_scope")
        self.assertIn("salary.xlsx", findings[0]["message"])

    def test_inside_scope_allowed(self):
        project = Path(r"D:\work\app")
        self.assertEqual(scope.scope_findings(r'python D:\work\app\src\main.py', project, [project]), [])
        self.assertEqual(scope.scope_findings(r'python src\main.py', project, [project]), [])

    def test_extra_scope_folder_allowed(self):
        project = Path(r"D:\work\app")
        out = scope.scope_findings(r'type D:\shared-data\report.csv', project,
                                   [project, Path(r"D:\shared-data")])
        self.assertEqual(out, [])

    def test_system_and_tool_paths_ignored(self):
        import os
        project = Path(r"D:\work\app")
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        cmd = '"%s\\System32\\cmd.exe" /c dir' % sysroot
        self.assertEqual(scope.scope_findings(cmd, project, [project]), [])

    def test_relative_parent_escape_flagged(self):
        project = Path(r"D:\work\app")
        out = scope.scope_findings(r'type ..\secrets\data.csv', project, [project])
        self.assertEqual(len(out), 1)

    def test_empty_command(self):
        self.assertEqual(scope.scope_findings("", Path(r"D:\work\app"), [Path(r"D:\work\app")]), [])


class ScopeIntegrationTests(unittest.TestCase):
    def test_out_of_scope_child_process_gets_alert_and_trust_report(self):
        with tmpdir() as td:
            home = td / "state"
            project = td / "project"
            project.mkdir()
            (project / "README.md").write_text("x", encoding="utf-8")
            private = td / "private"
            private.mkdir()
            (private / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            agent = td / "scope_agent.py"
            agent.write_text(SCOPE_AGENT, encoding="utf-8")

            result = runner.run_session(
                project, [sys.executable, str(agent), str(private / "data.csv")],
                home=home, port=0, dashboard=False, scan=True, quiet=True,
                enforce=True, task="Make an Excel sheet from the project folder",
            )
            self.assertEqual(result["exit_code"], 0)
            events = read_session_events(home, result["session"])
            scope_events = [e for e in events if e.get("type") == "scope"]
            self.assertTrue(scope_events, "no scope alert recorded")
            self.assertEqual(scope_events[0]["decision"], "alert")
            self.assertIn("outside the declared scope", scope_events[0]["reason"])

            # trust report files exist and mention the scope alert + task
            sdir = state.session_dir(home, result["session"])
            self.assertTrue((sdir / "trust.md").exists())
            self.assertTrue((sdir / "trust.json").exists())
            md = (sdir / "trust.md").read_text(encoding="utf-8")
            self.assertIn("Trust report", md)
            self.assertIn("Make an Excel sheet", md)
            self.assertIn("Out-of-scope access alerts", md)
            t = json.loads((sdir / "trust.json").read_text(encoding="utf-8"))
            self.assertEqual(t["counts"]["scope_alerts"], 1)
            self.assertEqual(t["task"], "Make an Excel sheet from the project folder")


class TrustReportTests(unittest.TestCase):
    def test_trust_markdown_sections(self):
        t = {
            "session": "s1", "task": "demo task", "project": "P", "risk": "HIGH",
            "started": "a", "ended": "b", "exit_code": 0, "scope": ["P"],
            "counts": {"blocked": 1, "alerts": 1, "scope_alerts": 0, "enforced": 0,
                       "files_created": 1, "files_modified": 0, "files_deleted": 0,
                       "processes": 1, "network": 0, "findings": 1, "scan_max_severity": "high"},
            "blocked": [{"type": "command", "target": "rm -rf /", "reason": "destructive_command"}],
            "alerts": [{"type": "file", "target": ".env", "reason": "File created"}],
            "scope_alerts": [], "files": {"created": ["a.py"], "modified": [], "deleted": []},
            "processes": [], "network": [],
            "findings": [{"severity": "high", "rule": "eval_usage", "message": "eval", "file": "a.py", "line": 1}],
            "review_notes": ["note one"], "generated": "now",
        }
        md = trust.trust_markdown(t)
        self.assertIn("Trust report", md)
        self.assertIn("HIGH", md)
        self.assertIn("Blocked (stopped)", md)
        self.assertIn("Alerts for you to review", md)
        self.assertIn("Security review of the generated code", md)
        self.assertIn("note one", md)


class ScannerVibeTests(unittest.TestCase):
    def test_new_rules_found(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "server.js").write_text(
                "app.use(cors());\n"
                "res.setHeader('Access-Control-Allow-Origin', '*');\n"
                "const debug = true;\n"
                "app.listen(3000, '0.0.0.0');\n"
                "const url = 'http://example.com/api';\n"
                "const q = f\"SELECT * FROM users WHERE id = {user_id}\";\n"
                "const h = hashlib.md5(b'x');\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            rules = {f["rule"] for f in rep["findings"]}
            for r in ("cors_wildcard", "debug_mode_enabled", "bind_all_interfaces",
                      "plain_http_url", "sql_injection", "weak_hash"):
                self.assertIn(r, rules)

    def test_review_notes_web_without_auth(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "app.py").write_text(
                "from flask import Flask\napp = Flask(__name__)\n"
                "@app.route('/')\ndef home():\n    return '<h1>hi</h1>'\n"
                "app.run(debug=True)\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            self.assertTrue(rep["review_notes"])
            self.assertTrue(any("authentication" in n for n in rep["review_notes"]))
            self.assertIn("debug_mode_enabled", {f["rule"] for f in rep["findings"]})


if __name__ == "__main__":
    unittest.main()
