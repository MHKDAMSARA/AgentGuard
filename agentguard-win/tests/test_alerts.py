import json
import time
import unittest
from pathlib import Path
from unittest import mock

from agwin import alerts, app, gateway, policy, state
from agwin.dashboard import build_state
from agwin.events import EventLog
from _testutil import tmpdir


class Window:
    """Stands in for the alert window process."""
    def __init__(self, code=None):
        self.code = code

    def poll(self):
        return self.code


def wait(check):
    end = time.monotonic() + 5
    while not check() and time.monotonic() < end:
        time.sleep(0.02)
    return check()


class AlertTests(unittest.TestCase):
    def test_every_block_of_the_gate_is_handed_on_and_nothing_else(self):
        with tmpdir() as td:
            home, got = state.ensure_dirs(td), []
            log = EventLog(home, "s", got.append)
            pol = policy.default_policy()
            gateway.gate_request({"tool": "bash", "command": "git status"}, log, pol)
            self.assertEqual(got, [])
            gateway.gate_request({"tool": "read", "path": str(Path(td) / ".env"), "agent": "claude"}, log, pol)
            self.assertEqual(len(got), 1)
            told = alerts.describe(got[0])
            self.assertEqual((told["who"], told["title"], told["started"]),
                             ("Claude Code", alerts.RULES["sensitive_path"], False))

    def test_trouble_with_the_alert_does_not_change_the_log(self):
        with tmpdir() as td:
            ev = EventLog(state.ensure_dirs(td), "s", mock.Mock(side_effect=OSError)).emit("command", decision="blocked")
            self.assertEqual(ev["decision"], "blocked")

    def test_one_window_and_the_same_thing_only_once(self):
        with tmpdir() as td, mock.patch.object(alerts, "_start", return_value=Window()) as start:
            a = alerts.Alerts(td)
            for target in ("one", "one", "two"):
                a({"target": target, "type": "command", "detail": {}})
            self.assertTrue(wait(lambda: len(state.read_json(a.file) or []) == 2))
            self.assertTrue(wait(lambda: start.called))
            self.assertEqual([i["what"] for i in alerts.take(td)], ["one", "two"])
            self.assertEqual(alerts.take(td), [])
            time.sleep(0.1)
            self.assertEqual(start.call_count, 1)

    def test_plain_notification_when_the_window_cannot_open(self):
        with tmpdir() as td, mock.patch.object(alerts, "_start", return_value=Window(1)), \
                mock.patch("agwin.notify.toast") as toast:
            a = alerts.Alerts(td)
            a({"target": "one", "type": "command", "detail": {}})
            self.assertTrue(wait(lambda: toast.called))
            self.assertFalse(a.file.exists())

    def test_switched_off(self):
        with tmpdir() as td, mock.patch.object(alerts, "_start") as start:
            a = alerts.Alerts(td, lambda: False)
            a({"target": "one", "type": "command", "detail": {}})
            time.sleep(0.2)
            self.assertFalse(start.called or a.file.exists())

    def test_commands_do_not_scroll_away_behind_processes(self):
        with tmpdir() as td:
            home = state.ensure_dirs(td)
            state.write_json(state.session_file(home, "s"), {"id": "s"})
            log = EventLog(home, "s")
            log.emit("command", target="git status", decision="allowed")
            for i in range(600):
                log.emit("process", target=str(i))
            self.assertEqual([e["target"] for e in build_state(home, "s")["actions"]], ["git status"])

    def test_the_app_checks_the_chosen_folder(self):
        with tmpdir() as td:
            (Path(td) / "a.py").write_text("eval(input())\n")
            api = app.Api(Path(td) / "home")
            with mock.patch.object(api, "_pick_folder", return_value=""):
                self.assertFalse(api.scan_folder()["ok"])
            with mock.patch.object(api, "_pick_folder", return_value=str(td)):
                got = api.scan_folder()
            self.assertTrue(got["ok"] and got["total"] == len(got["findings"]) > 0)

    def test_the_app_window_knows_the_same_rule_names(self):
        self.assertIn("const RULES = %s;" % json.dumps(alerts.RULES), app.page())


if __name__ == "__main__":
    unittest.main()
