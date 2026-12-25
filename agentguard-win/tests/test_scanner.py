import unittest
from pathlib import Path

from agwin import scanner, snapshot
from _testutil import tmpdir


class ScannerTests(unittest.TestCase):
    def test_clean_file_has_no_findings(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            self.assertEqual(rep["findings"], [])
            self.assertEqual(rep["summary"]["files_scanned"], 1)

    def test_planted_problems_are_found(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "app.py").write_text(
                'API_KEY = "sk-demo-0000000000000000000000000000"\n'
                'def f(x):\n    return eval(x)\n', encoding="utf-8")
            (p / "index.html").write_text(
                "<script>document.getElementById('o').innerHTML = name;</script>\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("openai_key", rules)
            self.assertIn("eval_usage", rules)
            self.assertIn("html_sink", rules)
            self.assertIn("critical", rep["summary"]["by_severity"])
            # the secret must be masked in the report
            for f in rep["findings"]:
                if f["rule"] == "openai_key":
                    self.assertNotIn("sk-demo-0000000000000000000000000000", f["excerpt"])

    def test_placeholders_are_not_flagged_as_hardcoded_secret(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "settings.py").write_text(
                'password = "your_password_here"\napi_key = "example_1234567890"\n', encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            self.assertNotIn("hardcoded_secret", {f["rule"] for f in rep["findings"]})

    def test_private_key_block_is_critical(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "key.txt").write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            rules = {f["rule"]: f for f in rep["findings"]}
            self.assertIn("private_key", rules)
            self.assertEqual(rules["private_key"]["severity"], "critical")

    def test_diff_mode_only_scans_new_files(self):
        with tmpdir() as td:
            home = Path(td) / "state"
            project = Path(td) / "proj"
            project.mkdir()
            (project / "old.py").write_text("eval('1')\n", encoding="utf-8")
            snap = home / "snap"
            snapshot.take_snapshot(project, snap)
            (project / "new.py").write_text("API_KEY = 'sk-demo-0000000000000000000000000000'\n", encoding="utf-8")
            rep = scanner.scan_project(project, snap, "s1")
            self.assertEqual(rep["mode"], "diff")
            self.assertEqual(rep["changes"]["added"], ["new.py"])
            self.assertEqual({f["file"] for f in rep["findings"]}, {"new.py"})

    def test_report_markdown_written(self):
        with tmpdir() as td:
            p = Path(td) / "proj"
            p.mkdir()
            (p / "x.py").write_text("eval('1')\n", encoding="utf-8")
            rep = scanner.scan_project(p, None, "s1")
            jp, mp = scanner.write_report(rep, Path(td) / "sess")
            self.assertTrue(jp.exists() and mp.exists())
            md = mp.read_text(encoding="utf-8")
            self.assertIn("eval_usage", md)

    def test_suspicious_extension(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "run.ps1").write_bytes(b"Write-Host hi\n")
            (p / "tool.exe").write_bytes(b"MZ\x90\x00garbage")
            rep = scanner.scan_project(p, None, "s1")
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("suspicious_file", rules)

    def test_binary_skipped(self):
        with tmpdir() as td:
            p = Path(td)
            (p / "data.bin").write_bytes(b"\x00\x01eval( sk-demo-0000000000000000000000000000")
            rep = scanner.scan_project(p, None, "s1")
            self.assertEqual(rep["findings"], [])


if __name__ == "__main__":
    unittest.main()
