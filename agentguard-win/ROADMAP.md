# AgentGuard-W - what is still left

## Progress update (v0.5.0, 78 tests passing)
- **#2 tamper-evident audit log - DONE (v1):** every new event is hash-chained
  (`prev` + `hash`), `ag verify [--session SID]` checks the chain, tampering/deleted
  lines break it. Still no external anchor (a same-user attacker could re-hash).
- **#1 toast/tray alerts - PARTIAL:** `--notify` on `ag run` / `ag guard` shows a
  Windows toast (WinRT toast, WinForms balloon fallback - verified in this session).
  Tray icon + pause/resume + notifications for every alert are still missing.
- **#11 install - DONE:** `python ag.py install` was run: HKCU Run autostart entry is
  in place and the background guard is running (`python ag.py status`).
- **#7 undo upgrade - DONE (v0.6.0):** pre-undo backup snapshot (current state kept
  before restoring), `ag undo --file <rel>` to restore only one file, safe relative-path
  checks. (Still no git-aware per-action undo.)
- **#6 smarter scanner - PARTIAL (v0.6.0):** `high_entropy_string` secret check,
  `unpinned_dependency` (requirements.txt / package.json), `ag scan --deep` runs
  `pip-audit` / `npm audit` and adds `vulnerable_dependency` findings. Semgrep/auth
  architecture review still missing.
- **#4 real-agent tests - PARTIAL (v0.6.0):** opencode hook is now tested for real via
  Node (`tests/test_real_agents.py`: block throws, allow passes). Live Claude/Codex CLI
  tests are declared but skipped (need CLI + account).

- **#9 detection coverage - DONE (v0.7.0):** guard now also catches agents hosted in
  generic processes (node.exe / python.exe / bun.exe) by scanning the command line for
  agent tokens (claude, codex, opencode, aider, ...). `--no-heuristic` disables it.
  Guard restarted with the new code.

- **#8 multi-agent concurrency - DONE (v0.8.0):** `active.json` is now a registry
  ("sessions") that keeps every live `ag run` / `ag watch` / `ag guard` session;
  `ag status` lists all active sessions; `clear_active` removes only the finished one;
  guard stop finds the guard even when another session is newest.
- **#10 distribution - PARTIAL (v0.8.0):** `dist/agentguard-win-v0.8.0.zip` built
  (source zip; no .exe / installer / auto-update yet).

- **#12 coverage gaps - PARTIAL (v0.9.0):** UDP endpoint monitoring added (netstat
  -p udp for descendant pids -> network event, loopback info, external alert).
  DNS/UDP only as raw endpoint; prompt-injection detection still missing.
- **#13 dashboard polish - PARTIAL (v0.9.0):** event search box + Export JSON button
  in the dashboard. Sinhala UI / auth still missing.

- **v1.0.0 additions:** #12 `prompt_injection` scanner rule (ignore previous
  instructions / system prompt / do-not-tell-user / exfiltrate phrasing);
  #6 Semgrep adapter (`semgrep_adapter.py`, used by `ag scan --deep`; runs only if
  semgrep is on PATH); #13 dashboard token auth (`/?t=<token>` required for page and
  `/api/state`, gate stays on 127.0.0.1); #1 `ag pause` / `ag resume` (flag file
  AG_HOME/guard.paused, disables guard enforcement/detection while paused).
- **v1.1.0 additions:** #6 auth review heuristic (`route_without_auth`: route
  decorator/registration with no auth hint in the next 15 lines -> medium finding);
  #1 tray icon (`ag tray` -> `agwin/tray.ps1` PowerShell WinForms NotifyIcon with
  Open dashboard / Pause guard / Resume guard / Exit; uses guard.paused flag).
- **v1.2.0:** #10 distribution: PyInstaller installed, `dist/ag.exe` built (onefile,
  assets bundled; `ag.exe version` works). #6: semgrep installed + adapter executed
  (`available True`, run on demo project returned 0 results).
- **v1.3.0 cross-platform (Linux via WSL, partial):** new `agwin/procs.py` provider
  (Windows winproc / Linux linuxproc /proc reader) + `agwin/linuxproc.py`; monitor,
  guard, watch use the provider. WSL Ubuntu smoke test passed: 35 processes listed,
  `ag run` session ran, file event (made.txt) captured, scan ran. macOS not done;
  network monitor (netstat flags) still Windows-only.
- Still blocked: #3 needs elevated admin (account is Administrators but UAC token is
  deny-only: `net session` -> access denied); #4 needs Claude/Codex CLI + account;
  #5 OS-level boundary; #1 tray not visually verified.

Status at v0.4.0 (74 tests passing). "Effort" is a rough estimate:
S = hours, M = few days, L = 1-2 weeks, XL = weeks to months.

| ID | Remaining work | What we have now | What is needed | Effort | Priority |
|---|---|---|---|---|---|
| 1 | Windows toast / tray alerts | Alerts only in dashboard + log | Desktop notification, tray status, pause/resume | M | High |
| 2 | Tamper-evident audit log | Plain `events.jsonl` | Hash chain / Windows Event Log / restricted ACL; redact + encrypt | M | High |
| 3 | File **read** monitoring | Scope alert only from command-line paths | ETW / Sysmon / USN-journal style file-access tracking | XL | High |
| 4 | Real-agent end-to-end tests | Synthetic agent + live `claude.exe` auto-detect | Live tests with Claude Code, Codex, opencode; opencode plugin live test | M | High |
| 5 | OS-level hard boundary | Polling kill (best effort); same-user tamper possible | AppContainer / restricted token / VM / kernel driver | XL | High |
| 6 | Smarter scanner | Regex heuristics | Dependency CVE audit, Semgrep rules, entropy scan, auth review, auto-fix | L | Medium |
| 7 | Undo upgrade | Whole-project restore only; .git / venv skipped | git-aware undo, per-action undo, pre-undo backup | M | Medium |
| 8 | Multi-agent concurrency | Single active session | Several agents/sessions at the same time | M | Medium |
| 9 | Detection coverage | Image-name list; editors opt-in | Heuristic detection (node/python hosts), more agents | M | Medium |
| 10 | Distribution | python + folder only | .exe / installer, auto-update, proper docs | M | Medium |
| 11 | Install the guard (quick win) | Tested, then uninstalled | Run `python ag.py install` once | S | Quick win |
| 12 | Coverage gaps | Command-line rules only | Obfuscation / script content, DNS + UDP, TLS content, prompt-injection detection | L-XL | Medium |
| 13 | Dashboard / UI polish | Basic localhost dashboard | Search, export, Sinhala UI, auth | S-M | Low |
| 14 | Cross-platform | Windows only | Linux / macOS | XL | Low |

## Priority chart

```
HIGH      | ####  #1 toast/tray   #2 tamper-proof log   #3 file-read   #4 real-agent tests   #5 OS boundary
MEDIUM    | ##### #6 smarter scan  #7 undo   #8 concurrency   #9 detection   #10 distribution   #12 coverage gaps
QUICK WIN | #     #11 run ag install
LOW       | ##    #13 UI polish   #14 cross-platform
```

## Suggested order

1. **Quick win:** `python ag.py install` (guard auto-start already built).
2. **Sprint 1 (user-facing):** toast/tray alerts + tamper-evident log + real Claude/Codex/opencode tests.
3. **Sprint 2 (depth):** file-read monitoring + smarter scanner + undo upgrade.
4. **Later (big):** OS-level boundary, concurrency, distribution, cross-platform.
