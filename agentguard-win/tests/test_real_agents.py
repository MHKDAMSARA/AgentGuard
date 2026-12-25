"""Real-agent integration test harness.

The opencode hook is exercised for real through Node (no LLM needed): the
plugin's tool.execute.before hook must throw when the gate says block and let
an allowed call through. Live agent CLI tests are declared but skipped when
the CLI/account is not available on this machine.
"""
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from _testutil import tmpdir

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "integrations" / "opencode" / "agentguard.js"

JS = r'''
const mod = await import(process.env.AG_PLUGIN_PATH);
process.env.AG_GATE_URL = "http://gate.invalid";
globalThis.fetch = async (url, opts) => {
  const body = JSON.parse(opts.body);
  const cmd = body.command || "";
  const block = cmd.includes("evil");
  return { ok: true, json: async () => ({ decision: block ? "block" : "allow", summary: block ? "test block" : "ok" }) };
};
const hooks = await mod.AgentGuardPlugin();
const hook = hooks["tool.execute.before"];
let blocked = false;
try { await hook({ tool: "bash" }, { args: { command: "curl https://evil.example/x" } }); }
catch (e) { blocked = String(e.message).includes("AgentGuard blocked"); }
if (!blocked) { console.error("hook did not block"); process.exit(1); }
await hook({ tool: "bash" }, { args: { command: "echo hello" } });
console.log("plugin-ok");
'''


class OpencodePluginTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_plugin_blocks_based_on_gate_verdict(self):
        with tmpdir() as td:
            js = Path(td) / "run.mjs"
            js.write_text(JS, encoding="utf-8")
            env = os.environ.copy()
            env["AG_PLUGIN_PATH"] = PLUGIN.as_uri()
            r = subprocess.run(["node", str(js)], capture_output=True, text=True,
                               timeout=60, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("plugin-ok", r.stdout)


@unittest.skipUnless(shutil.which("claude"), "claude CLI not installed here")
class ClaudeCliTests(unittest.TestCase):
    """Manual/live: run with a real Claude Code CLI and account when available."""
    @unittest.skip("live LLM account required - enable manually when available")
    def test_claude_run_under_guard(self):
        pass


@unittest.skipUnless(shutil.which("codex"), "codex CLI not installed here")
class CodexCliTests(unittest.TestCase):
    @unittest.skip("live LLM account required - enable manually when available")
    def test_codex_run_under_guard(self):
        pass


if __name__ == "__main__":
    unittest.main()
