import json
import unittest
from pathlib import Path

from agwin import policy, state
from _testutil import tmpdir


class PolicyTests(unittest.TestCase):
    def test_default_is_valid(self):
        pol = policy.normalize_policy(policy.default_policy())
        self.assertIn("api.anthropic.com", pol["allow_hosts"])
        self.assertFalse(pol["allow_write_outside_project"])

    def test_unknown_field_rejected(self):
        with self.assertRaises(policy.PolicyError):
            policy.normalize_policy({"version": 1, "alow_hosts": []})

    def test_raw_ip_allowlist_rejected(self):
        with self.assertRaises(policy.PolicyError):
            policy.normalize_policy({"allow_hosts": ["1.2.3.4"]})

    def test_bad_host_rejected(self):
        with self.assertRaises(policy.PolicyError):
            policy.normalize_policy({"allow_hosts": ["not a hostname"]})

    def test_bad_regex_rejected(self):
        with self.assertRaises(policy.PolicyError):
            policy.normalize_policy({"extra_block_patterns": ["("]})

    def test_project_policy_wins_over_global(self):
        with tmpdir() as td:
            home = Path(td) / "home"
            project = Path(td) / "proj"
            (home).mkdir()
            (project / ".agentguard").mkdir(parents=True)
            (home / "policy.json").write_text(json.dumps({"allow_hosts": ["global.example"]}), encoding="utf-8")
            (project / ".agentguard" / "policy.json").write_text(
                json.dumps({"allow_hosts": ["project.example"]}), encoding="utf-8")
            pol, src = policy.load_policy(project, home)
            self.assertEqual(pol["allow_hosts"], ["project.example"])
            self.assertIn(".agentguard", src)

    def test_write_default_policy_refuses_overwrite(self):
        with tmpdir() as td:
            p = Path(td) / "policy.json"
            policy.write_default_policy(p)
            with self.assertRaises(FileExistsError):
                policy.write_default_policy(p)
            policy.write_default_policy(p, force=True)

    def test_host_allowed_wildcard(self):
        self.assertTrue(policy.host_allowed("a.b.example.com", ["*.example.com"]))
        self.assertFalse(policy.host_allowed("example.com", ["*.example.com"]))
        self.assertTrue(policy.host_allowed("api.anthropic.com", ["api.anthropic.com"]))
        self.assertFalse(policy.host_allowed("xapi.anthropic.com", ["api.anthropic.com"]))


if __name__ == "__main__":
    unittest.main()
