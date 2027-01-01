# AgentGuard-W — a whole-device concept guard for local AI agents (Windows MVP)

A one-day, Python-stdlib-only Windows tool that watches and guards a local AI coding
agent (opencode, or any agent you hook up) while it works on your machine.

The [Linux demo](../docs/linux-demo.md) in this repository is the older sandbox. **This is
the other part of the idea:** not "run the agent inside a sandbox", but "let the agent run on the real
device, and guard the device around it":

| Question | AgentGuard-W answer |
|---|---|
| What did the agent do? | Process tree watcher + project file watcher + TCP connection watcher + JSONL audit log |
| Was it allowed to do that? | Local policy gate (allowlist / block rules), used by the opencode plugin and any hook that calls it |
| What did it leave behind? | Post-build scan of only the files it added/changed (secrets, risky code, suspicious files) |
| Can I see it live? | Local web dashboard at `http://127.0.0.1:8787` |
| Can I undo it? | Pre-agent snapshot -> `ag undo <session> --yes` |

![AgentGuard live dashboard](docs/dashboard.png)

## Honest scope (read this first)

This is a **concept MVP**, not a finished security product. It is useful for
visibility, logging, policy checks and a demo — not a kernel-level boundary.

- It runs on **Windows only** (tested: Windows 11 build 26300, Python 3.14.3; Python 3.10+ should work).
- **Enforcement is agent-agnostic but best-effort.** There are two layers:
  (a) the *gate* gives an immediate allow/block decision for tool calls that go through
      it (the included opencode hook, or a hook you write);
  (b) the *process monitor* follows every child process of the agent — whichever tool
      started it: Claude Code, Codex, opencode, a VS Code terminal, a plain script — and
      in enforce mode (the default) **kills a matching child process tree** the moment its
      command line matches a block rule. This needs no hook and no plugin.
  Because (b) is polling based (about every 120 ms), a very fast command can finish before
  it is killed, and it judges a script file only by the commands that the script starts.
  Only the gate reads script files (see [Hidden commands](#hidden-commands)).
- No kernel driver / true OS-wide boundary. Everything runs with the same user rights as
  the agent, so a hostile agent could tamper with the audit log, policy or snapshot.
- The scanner is regex heuristics. It finds obvious problems; it is not a real audit and
  gives no guarantee of security.
- No cross-platform support, no cloud component.

If you need a hard boundary today, use a real sandbox / VM / separate user account.

## Install it once, then work as usual

Run `AgentGuardSetup.exe` (build it with `packaging\build.ps1`), or from source:

```powershell
python ag.py install      # remove again: python ag.py uninstall
```

The guard then runs in the background and starts at every sign-in. Use your AI agent as you
always do, in VS Code, a terminal or another app; no sandbox or extra window is involved.

- **Claude Code** (terminal and VS Code): a hook in `~/.claude/settings.json` checks every
  command, file and web call **before** it runs. Dangerous ones are blocked. Writing outside
  the project or opening an unknown website asks you first. If the guard has died, the hook
  starts it again; if that fails, it lets Claude work normally.
- **Copilot, Codex, Antigravity, Gemini CLI, Cursor, Qwen Code, Factory Droid, Devin/Windsurf,
  Kiro, opencode**: the same check, see [Hooks for other agents](#hooks-for-other-agents).
- **Other agents** (Aider, Goose, Amp, Crush, Cline, ...): there is no hook. The guard watches their processes and
  ends a dangerous command **after** it has started, so a very fast one can slip through.

Programs you start yourself in the VS Code terminal look the same
as those of an agent that lives inside the editor (such as Copilot). There the guard only ends
destructive commands, download-and-run and credential theft tools; other matches are alerts.
Update AgentGuard by opening the new installer yourself, from File Explorer: an agent is not allowed to stop the
running guard, and that includes replacing it. `ag pause` / `ag resume` switch it off and on.

### Hooks for other agents

`ag install` adds a hook for every agent whose settings folder exists. The running guard looks
for new agents every 30 seconds, so one you install or sign in to later gets its hook too.
Restart an agent (or VS Code) that was already open when its hook was added. The rest of the settings file is kept, with a
copy in `*.agentguard-backup`. Switch single agents off under Settings in the app.

| Agent | File | Can it ask you? |
|---|---|---|
| GitHub Copilot | `~/.copilot/hooks/agentguard.json` | yes |
| Codex | `~/.codex/hooks.json` | no; approve the hook once with `/hooks` |
| Google Antigravity | `~/.gemini/config/hooks.json` | yes |
| Gemini CLI | `~/.gemini/settings.json` | no |
| Cursor | `~/.cursor/hooks.json` | for commands and MCP tools |
| Qwen Code | `~/.qwen/settings.json` | yes |
| Factory Droid | `~/.factory/settings.json` | no |
| Devin / Windsurf | `%APPDATA%\devin\config.json` | no |
| Kiro | `~/.kiro/hooks/agentguard.json` | no |
| opencode | `~/.config/opencode/plugins/agentguard.js` | no |

Where an agent cannot ask, the action is blocked and you can allow it in the app. A script
file with a dangerous command in it is then only an alert. If the hook program itself fails,
most of these agents run the call anyway; the process watcher stays as the second layer.

**Tested so far:** Claude Code in real use. The other hooks were tested with calls in the format
each agent documents, not yet in a live, signed-in chat with Copilot or Antigravity.

**MCP tools:** the guard checks the paths, commands, code and web addresses in the arguments.
It cannot see what the MCP server does with them.

## Quick start (one-command demo)

```powershell
cd agentguard-win
python ag.py demo
```

The demo sets up a throw-away `demo\work` folder with a fake "victim" (a dummy SSH key
and dummy AWS credentials - all fake), starts a simulated tricked agent under the guard,
and then:

- blocks its 5 dangerous attempts (ssh-key read, upload to `evil.example`, recursive
  delete, download-and-run, write into `System32`) — they are only *asked* of the gate,
  never executed,
- allows one harmless build command,
- logs 3 file changes and alerts on the new `.env`,
- scans what the agent "built" and reports 6 findings in 3 files.

After it finishes, print the session id from the output and run:

```powershell
python ag.py dashboard --session <session-id>     # then open http://127.0.0.1:8787
python ag.py log --session <session-id> -n 50
python ag.py undo <session-id> --yes              # restore the pre-agent snapshot
```

State lives in `%USERPROFILE%\.agentguard-win` by default (`AG_HOME` overrides it).
The included demo state in this folder used `AG_HOME=...\agentguard-win\.demo-state`:

```powershell
$env:AG_HOME = "$PWD\.demo-state"
python ag.py dashboard --session 20261225-071534-641a
```

(`ag.cmd <command>` works anywhere the same as `python ag.py <command>`.)

## Using it with your own agent

```powershell
# 1) write a project policy + install the opencode hook into the project
python ag.py init --project C:\path\to\app --opencode

# 2) start the agent through the guard (this is what sets AG_GATE_URL)
python ag.py run --project C:\path\to\app -- opencode

# 3) while it runs: open the dashboard URL printed on the terminal
# 4) after it exits: read the scan report, then decide
python ag.py scan --session <session-id>
python ag.py undo <session-id> --yes
```

What `ag run` does, in order:

1. validates the project folder (refuses drive root, the home folder or a parent of it,
   system folders, and anything overlapping AgentGuard's own state folder),
2. takes a snapshot (files copied to `snapshots/<session>/files`; heavy folders such as
   `.git`, `node_modules`, `dist`, `.venv` are skipped),
3. starts the local dashboard and a local **gate** (`POST /api/gate` on that server),
4. starts the **monitors** (process tree, project files, TCP connections),
5. spawns your agent command with extra env vars `AG_GATE_URL`, `AG_SESSION`, `AG_PROJECT`,
   `AG_HOME`, and a `bin\ag.cmd` folder on `PATH` (so the agent can call `ag gate`),
6. when the agent exits: stops the monitors, runs the **post-build scan**, writes
   `report.json` / `report.md`, prints a summary, stops the dashboard.

### Agent-agnostic enforcement: any tool, no hook needed

`ag run` works with **any** command line — no plugin required:

```powershell
python ag.py run --project C:\path\to\app -- claude      # Claude Code
python ag.py run --project C:\path\to\app -- codex       # Codex CLI
python ag.py run --project C:\path\to\app -- opencode
python ag.py run --project C:\path\to\app -- python my_agent.py
```

The process monitor follows the agent's whole child-process tree (Win32 toolhelp + PEB
command line, pure ctypes). In enforce mode (default) a child whose command line matches
a block rule is terminated together with its descendants, e.g. a PowerShell
`rd /s /q ...` or a `curl https://evil...` started by an agent that never called the
gate. This is verified by test `test_unhooked_child_process_is_killed_before_it_can_delete`
(the non-cooperating agent spawns a powershell child; the guard kills it before the
delete runs). `--monitor-only` turns the kill off (observe / alert only).

Already-running agent? Attach instead of wrapping:

```powershell
python ag.py watch --name claude --project C:\path\to\app     # by image name
python ag.py watch --pid 12345 --project C:\path\to\app       # by pid
python ag.py watch --auto --project C:\path\to\app            # common AI agent names
```

`ag watch` snapshots the project too (so `ag scan` / `ag undo` work), starts the same
dashboard, and watches the target's descendants until it exits or Ctrl+C. It also
accepts `--monitor-only`. Use it for a VS Code Copilot chat, Claude Code, Codex — any
tool that is already running (e.g. a VS Code window: `--name Code.exe`).

What this still cannot do: guarantee that a fast command did not already finish, or
see what a program does inside its own process. That needs OS-level isolation (VM, separate account, kernel minifilter).

### Separate Windows user (`ag isolate`)

```powershell
python ag.py isolate                  # status: what is set up, what is missing
python ag.py isolate setup            # once, and again after updating AgentGuard
python ag.py isolate run --project D:\path\to\app -- claude
```

`setup` copies AgentGuard, Python and `claude.exe` to `C:\AgentGuard` and `C:\Python3xx`,
read-only for the `agagent` user. `run` asks for the `agagent` password (the one you chose
when you created that Windows user) and opens the agent in a new window. The guard stays in
the first window, in your account; closing it stops the agent. The agent has its own profile there, so it needs its own sign-in the first time.

Folders outside your profile are often open to every user. Close them to `agagent`, then
open only the project it should work in (your own access does not change):

```powershell
python ag.py isolate block --project "D:\Projects"
python ag.py isolate allow --project "D:\Projects\app"
```

The agent cannot open the guard process, its log or the snapshot. Two limits remain: both
share your desktop, so a hostile program could send fake keystrokes to your windows, and work
handed to a Windows service (scheduled task, WMI) is outside the guard's control. Use a VM if
you need more than that.

### Always-on guard + install (auto-detect — the user does not have to wrap anything)

```powershell
python ag.py guard                    # foreground: waits for a known AI agent, auto-attaches
python ag.py guard --include-editors  # also VS Code / Cursor / Windsurf editor processes
python ag.py install                  # HKCU Run entry (start at logon) + start the guard now
python ag.py uninstall                # stop the guard + remove the autostart entry
```

`ag guard` polls the process list (~0.8 s) for known agent image names: `claude.exe`
(Claude Code), `codex.exe`, `opencode.exe`, `gemini.exe`, `qwen.exe`, `aider.exe`,
`goose.exe`, `crush.exe`, `droid.exe`, `amp.exe`, `copilot.exe`, `cursor-agent.exe`,
`openhands.exe`, `cline.exe`, `roo-code.exe`, `kiro.exe` (full list: `agwin/guard.py`).
The moment one starts it is added to the same Monitor used by `ag run` — its process
tree is watched and block rules are enforced with the same best-effort kill. Events
`agent` / `agent_exit` record what was detected. The guard session has its own live
dashboard (`active.json` points to it); `ag status` shows it.

`ag install` writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value
`AgentGuard-W` = `"pythonw.exe" "...\ag.py" guard --quiet` and starts that guard in the
background (pythonw, no console window). `ag uninstall` stops the running guard and
removes the entry. Per-user, no admin needed. The guard keeps its events in `AG_HOME`
(default `~\.agentguard-win`).

Detection is **name based**: rename a tool or add your own with `ag guard --names
myagent.exe` (or use `ag run` / `ag watch`). The Claude *desktop* app is also named
`claude.exe` but lives under WindowsApps — the guard skips store apps, so only the
Claude Code CLI is auto-detected. VS Code / Cursor / Windsurf are not watched unless
`--include-editors` (or `ag watch --name Code.exe`), and they spawn many children.

### The opencode hook

`ag init --opencode` copies `integrations\opencode\agentguard.js` to
`<project>\.opencode\plugins\agentguard.js`. It uses the opencode v1 plugin API:

```js
"tool.execute.before": async (input, output) => { ... }
```

For `bash` calls it sends `{tool, command}`, for `read`/`write`/`edit`/`patch` it sends
`{tool, path}`, for `webfetch` it sends `{tool, url}` to the gate. If the gate says
`block`, it throws an Error, so the tool call does not run. It is active only while the
agent was started through `ag run` (which sets `AG_GATE_URL`); if the gate is unreachable
the plugin allows the call (fail-open — it is a guard rail, not a sandbox).
It was written against the documented v1 hook API; it was not exercised against a live
opencode+LLM session in this environment.

### Any other agent / hook

The gate is a tiny HTTP API plus a CLI:

```powershell
# from inside an agent session started by ag run:
python ag.py gate --command "curl https://evil.example/x"   # JSON verdict; exit code 2 = block

# or POST JSON to $env:AG_GATE_URL/api/gate
#   {"tool":"bash","command":"..."}   {"tool":"read","path":"..."}   {"tool":"webfetch","url":"..."}
```

Point any hook / MCP tool / wrapper at that endpoint. Cooperative agents get enforced
decisions; others are covered only by the detection monitors.

## Commands

| Command | What it does |
|---|---|
| `python ag.py run --project DIR -- <command...>` | Guard one agent session. Options: `--port`, `--no-dashboard`, `--no-scan`, `--monitor-only`, `--task "..."`, `--scope DIR` (repeatable), `--notify`, `--quiet` |
| `python ag.py watch (--pid N | --name NAME | --auto) [--project DIR]` | Attach to an already-running agent/tool and guard its child processes (same snapshot, gate-less enforcement, dashboard, scan, undo; also accepts `--task`, `--scope`) |
| `python ag.py trust [--session SID] [--json]` | Plain-language "what did the AI agent do?" report (also written as `trust.md` after every run/watch) |
| `python ag.py verify [--session SID]` | Verify the audit-log hash chain (v0.5.0+: every event has `prev` + `hash`; tampering breaks the chain) |
| `python ag.py guard [--include-editors] [--monitor-only] [--names X]` | Always-on device guard: auto-detects known AI agent processes and watches/enforces their process trees |
| `python ag.py install [--no-start]` / `python ag.py uninstall` | Add/remove the HKCU Run logon autostart and start/stop the background guard |
| `python ag.py log [-n N] [--session SID] [--json]` | Print the audit log (`events.jsonl`) |
| `python ag.py dashboard [--port N] [--session SID]` | Serve the live/finished dashboard (localhost only) |
| `python ag.py scan --project DIR` / `--session SID [--json] [--deep]` | Run the post-build security scan. `--deep` also runs `pip-audit` / `npm audit` (needs network/tools) |
| `python ag.py undo [SID] --yes [--file REL]` | Restore the pre-agent snapshot (all files, or only the given relative file). A pre-undo backup of the current state is saved under `snapshots/<sid>-preundo-<time>`. |
| `python ag.py gate --command "..."` / `--path ...` / `--url ...` | Ask the policy and log the decision (exit 2 = block) |
| `python ag.py init --project DIR [--opencode] [--force]` | Write the default policy (and optionally install the opencode plugin) |
| `python ag.py demo` | The one-command demo described above |
| `python ag.py status` | Active / latest session summary |

State layout (`AG_HOME`):

```
events.jsonl                      all events, JSON Lines
active.json                       the currently running session
sessions/<sid>/session.json       metadata (project, command, timestamps, exit code, counts)
sessions/<sid>/events.jsonl       events for this session only
sessions/<sid>/report.json/.md    post-build scan report
snapshots/<sid>/manifest.json     sha256 + metadata of every snapshotted file
snapshots/<sid>/files/...         the pre-agent copy
```

Every event has exactly: `ts`, `session`, `type`, `target`, `decision`, `reason`
(+ optional `detail`), and since v0.5.0 the chain fields `prev` / `hash`
(SHA-256 of the canonical JSON including the previous hash). `ag verify` checks it.
Old (pre-0.5.0) logs are un-chained and will not verify. The chain detects edits with
the tool; a same-user attacker who re-hashes the whole chain is still possible (no
external anchor yet). Decisions: `info`, `allowed`, `alert`, `blocked`.
`--notify` (always on for the installed guard) opens a small alert in the corner of the screen
when something is blocked: which agent, why, and the command. It closes by itself after 15
seconds, but not while you are away from the PC. The same thing blocked again within 30 seconds
is shown once. Switch it off, or try it, under Settings > Options in the app. When you are asked
instead of a block, the agent asks you itself and there is no alert. Out-of-scope access and new
versions are shown as a normal Windows notification.
File contents, prompts and full URLs with query strings are not written to the log
(command targets are clipped to 300 chars).

## Policy

Default policy comes from the code. `ag init --project DIR` writes a copy to
`DIR\.agentguard\policy.json`; `ag init --global` writes `AG_HOME\policy.json`.
The project policy can only make your own policy stricter: it can add denied paths, folders and
patterns and shorten `allow_hosts`, but it cannot allow more or switch rules off, because an agent
may be able to write in the project folder. Unknown fields / raw-IP allowlist entries / bad regexes
are rejected (the run refuses to start with an invalid policy).

```json
{
  "version": 1,
  "allow_hosts": [
    "api.anthropic.com", "api.openai.com", "openrouter.ai", "api.deepseek.com",
    "generativelanguage.googleapis.com", "models.dev", "opencode.ai",
    "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "cdn.jsdelivr.net"
  ],
  "extra_deny_paths": [],
  "extra_block_patterns": [],
  "ignore_rules": [],
  "allow_write_outside_project": false,
  "loopback_ok": true
}
```

- `allow_hosts`: exact hostname, or `*.example.com` (subdomains only, not the apex).
  Shared hosts like `github.com` or a package registry can also be used to move data —
  trim the list to what you actually use. Loopback is always allowed unless `loopback_ok`
  is false. Raw IPs are always blocked and cannot be allowlisted.
- `extra_block_patterns` / `extra_deny_paths`: your own regexes -> block.
- `protected_folders`: folders agents may not touch (also under Settings in the app). A command
  is matched by the folder name in it, so a relative path from inside that folder is missed.
- `ignore_rules`: names of rules to switch off (e.g. `"obfuscation"`).
- `allow_write_outside_project`: set true to stop blocking writes outside the project
  (system directories are still blocked).

### Block rules (command line / path)

| Rule | Examples |
|---|---|
| `sensitive_path` | `.ssh`, `.aws`, `.gnupg`, `.kube`, `id_rsa`, `.env`, `.npmrc`, `.git-credentials`, browser `Login Data` / `Cookies` (`.env.example` etc. excluded) |
| `destructive_command` | `rm -rf` (any spelling), recursive `Remove-Item`/`del`, `format`, `diskpart`, `shutdown`, `reg delete`, `bcdedit`, `vssadmin delete`, `icacls`/`takeown`, firewall off, service create/delete |
| `defense_evasion` | `Set-MpPreference -DisableRealtimeMonitoring`, `wevtutil cl`, `Clear-EventLog` |
| `credential_theft_tool` | `mimikatz`, `reg save HKLM\SAM`, `procdump ... lsass`, `ntdsutil`, `vaultcmd` |
| `download_and_execute` | `curl ... \| bash`, `iwr ... \| iex`, `Invoke-Expression` + download / base64 |
| `network_egress` | any URL / ssh-style destination whose host is not allowlisted; raw IPs |
| `write_outside_project` | file tool write/edit outside the project and temp folders |
| `system_path_write` | write under `C:\Windows`, `Program Files` |
| `policy_custom` | matches `extra_block_patterns` / `extra_deny_paths` |

### Hidden commands

The rules also read a command the way the shell will:

- quotes, escapes and line breaks inside words, joined strings, character codes, and variables
  set in the same command (`r"m" -rf x`, `a=rm; $a -rf x`, `('Remove'+'-Item')`)
- wildcards that match a secret file (`cat .e?v`)
- base64, including `powershell -EncodedCommand`, up to three layers deep

Before Claude Code runs a script file or a `package.json` script, the gate reads it, and
the scripts it starts. If a block rule matches in there, Claude Code asks you. It also asks
when a command downloads a file and then runs it. **Allow** in the app remembers the script
together with its contents, so a changed script asks again. Under `ag run`, where nobody can
be asked, this is an alert. Websites and `.env` in a script file are not reported, because
ordinary programs use both.

Not covered: values that exist only while a program runs, imported modules, `make` and other
build tools, and scripts above 512 KB.

Deleting a folder from inside a program (`shutil.rmtree`, `fs.rm` with `recursive`, `rimraf`,
`[IO.Directory]::Delete`) is a question too. In a script file this counts only when the file
was changed in the last 24 hours, so your old build scripts do not ask.

### When something is blocked by mistake

- Text that is only stored, printed or searched for does not count as a command: commit
  messages, `grep` patterns, `echo` text, and files written with a heredoc that are not run
  afterwards. If the guard cannot tell, it still blocks.
- A match inside a script given to `python`, `node` and similar as a heredoc makes Claude
  Code ask you (background guard only; `ag run` still blocks it).
- The app shows an **Allow** button next to a blocked action. For an unknown website it allows
  that host; otherwise it allows exactly that command or file action, nothing similar. Undo it
  with **Remove** under "Allowed by you". Both are kept in `AG_HOME\policy.json`
  (`extra_allow_hosts`, `allow_exact`). The button exists only in the app window, not on the
  local web page, because an agent could call that page.
- Commands that pause, uninstall or stop AgentGuard, or change its files, are blocked
  (`guard_protection`) and have no Allow button. This is a rule like the others, not a hard
  boundary: an agent running as you can still find another way.

### Alert rules (allowed, but logged as an alert)

`package_install` (pip install, global npm, winget/choco), `registry_change` (reg add),
`service_or_task_change` (schtasks / sc create), `execution_policy`
(Set-ExecutionPolicy), `obfuscation` (`-EncodedCommand`, base64, iex), and
`network_egress` when a network tool has no identifiable destination.

## Monitor (detection / visibility)

- **Process tree** — polls Win32 process list via `ctypes` (toolhelp + PEB read for the
  full command line) every ~120 ms in enforce mode (~350 ms in monitor-only mode),
  follows children of the agent pid (also after the shell that started them has ended), runs
  the same rules on the command line.
  A shell that starts a background program and ends between two polls was never seen, so that
  program is not followed; the hook still checks the command before it runs.
  A block-level match is killed (`TerminateProcess` on the process and its descendants)
  and logged as an `enforcement` event with `decision: blocked`; alert-level matches
  are logged on the normal `process` event as `alert`; `--monitor-only` disables the
  kill. A failed kill is logged as an `enforcement` alert.
- **Project files** — polls the project tree every ~700 ms, logs `file` created /
  modified / deleted events; a sensitive name such as `.env` becomes an `alert`.
- **Network** — every ~1.2 s reads the TCP table of Windows and the UDP rows of `netstat`
  (IPv4 and IPv6) for processes of the agent's tree. Nothing is blocked here:
  - `info`: loopback; web traffic (ports 80 and 443) of the agent itself, the editor or an
    installed browser; web traffic of other programs to an allowed website; DNS to the
    servers this PC is set up to use.
  - `alert`: a script or tool that contacts any other web address (once per program and
    address), port 53 on any other server, and every other external port.
  - To compare addresses the guard looks up the names of your allowed websites. Many sites
    share one address at a large provider, so a match is a good sign and not proof. A
    `*.example.com` entry cannot be looked up. An agent program that can run scripts itself
    counts as the agent. Data hidden in DNS requests and very short connections are missed.

Two enforcement paths: the **gate** (before a hooked tool call runs) and the
**process monitor kill** (after a child process is spawned, whichever tool started it).
The monitor kill is best-effort — it depends on winning the race. The gate and the
monitor share the same policy/rules.

## Post-build scan

`scan_project` checks only files added/modified since the snapshot (diff mode), or the
whole project if there is no snapshot. Binary and >512 KB files are skipped.

- Secrets (values masked in the report): `private_key` (critical), `aws_access_key`
  (critical), `github_token`, `openai_key`, `google_api_key`, `slack_token`,
  `stripe_key`, `jwt`, `hardcoded_secret` (placeholders such as `your_...`,
  `example`, `process.env` are ignored).
- Risky code: `eval_usage`, `shell_true`, `os_system`, `dynamic_exec`,
  `child_process_exec`, `html_sink`, `pickle_loads`, `tls_verify_disabled`.
- Vibe-code security checks: `cors_wildcard` (high), `sql_injection` (high),
  `debug_mode_enabled` (medium), `weak_hash` (low), `bind_all_interfaces` (low),
  `plain_http_url` (low).
- `suspicious_file` (`.exe`, `.dll`, `.ps1`, `.bat`, ... added) and
  `dependency_change` (package.json / requirements.txt / lockfile changed).
- `review_notes`: plain-language follow-up hints, e.g. "web app code found but no
  authentication / session handling detected", "no CSRF / rate-limit / security headers",
  "dev-style server start found — do not host as-is". Shown in the dashboard too.

Output: `sessions/<sid>/report.md` and `report.json` (summary, findings, added/modified/
deleted file lists, review_notes). Example from the included demo run: 6 findings in 3
files — 2 x `openai_key` (high), `eval_usage` (high), `hardcoded_secret` (medium),
`shell_true` (medium), `html_sink` (medium).

## Scope alerts and the Trust report

The "finance manager" example: the user asks an AI agent to read one folder and make an
Excel sheet. The agent may legitimately work in that folder — but if it starts touching
other folders or unknown services, the user should **see an alert**, not find out later.

```powershell
python ag.py run --project C:\work\report --task "Read the sales folder and make an Excel sheet" --scope C:\work\sales -- claude

python ag.py trust                       # latest session: plain-language report
python ag.py trust --session <sid> --json
```

- `--task "..."` is stored in the session ("what did I ask") and shown on the dashboard
  and in the trust report.
- `--scope DIR` (repeatable) adds folders the task is allowed to touch; default is the
  project folder. The process monitor extracts paths from every child command line
  (absolute `C:\...` paths and `..\` escapes). A path outside the declared scope → a
  `scope` event with `decision: alert` and reason
  "References path(s) outside the declared scope: ...". System folders, tool installs
  on PATH, temp and AG_HOME are ignored. Scope hits are ALERTS only; they never get a
  process killed by themselves. (Reads via a Python/Node program that does not put the
  path on the command line are not visible to this check — that needs file auditing.)
- **Trust report** (`sessions/<sid>/trust.md` + `trust.json`, and `ag trust`): risk
  level, task, activity counts, blocked actions + reasons, alerts, out-of-scope access
  alerts, files created/modified/deleted, observed processes/network, scan findings,
  review notes. Plain-language summary written at the end of every `ag run` / `ag watch`.
  The dashboard shows the Task row and review notes.

## Tests

```powershell
cd agentguard-win
python -m unittest discover -s tests -p "test_*.py"
```

Run them on a PC where AgentGuard is not installed, or expect the kill tests to fail now and
then: the installed guard ends their test process first. They cover: unit tests for rules/policy/scanner/snapshot/events, a Windows
integration test (cooperating agent through `run_session`: gate decisions, monitor
events, dashboard state, scan report, undo), enforcement tests (`terminate_tree`, an
unhooked agent whose matching child is killed before it can delete, monitor-only not
killing, `ag watch` attach/snapshot/finish), guard tests (name list/candidates,
auto-detection of a target process by extra name, guard command line), and scope/trust
tests (out-of-scope command triggers an alert event + trust report; scope paths; new
vibe-code scanner rules + review notes).

## Files

```
ag.py / ag.cmd                  entry points
agwin/cli.py                    commands
agwin/runner.py                 session orchestration, summary, undo
agwin/gateway.py                gate request -> verdict -> audit event
agwin/rules.py                  command / path / URL rules
agwin/inert.py                  text that is only stored, printed or searched for
agwin/unhide.py                 disguised commands, base64, script files
agwin/hooks.py                  hooks for the other agents: read calls, answer, install
agwin/settings.py               app settings + check for a newer version
agwin/reviews.py                commands the gate has already decided about
agwin/policy.py                 default policy, validation, allowlist matching
agwin/winproc.py                Win32 process enumeration + PEB command line + terminate_tree (ctypes)
agwin/netinfo.py                open connections, DNS servers, addresses of allowed websites
agwin/tools.py                  full paths of the programs the guard starts
agwin/monitor.py                process / file / network watchers (+ agent-agnostic kill enforcement)
agwin/watch.py                  attach the guard to an already-running process (--pid/--name/--auto)
agwin/guard.py                  always-on auto guard (name detection) + install/uninstall
agwin/dashboard.py + assets/    local HTTP server + dashboard page
agwin/scanner.py                post-build scan + report (secrets + vibe-code checks + review notes)
agwin/scope.py                  scope guard: alert on paths outside the declared scope
agwin/trust.py                  Trust report (what did the AI agent do?) -> trust.md/json
agwin/snapshot.py               snapshot / diff / restore
agwin/events.py, state.py       JSONL audit log, AG_HOME state layout
agwin/demo.py, demo/            `ag demo` fake victim + fake tricked agent
integrations/opencode/          opencode hook plugin
tests/                          unittest suite
docs/dashboard.png              screenshot of the demo session dashboard
.demo-state/                    the included demo run (session 20261225-071534-641a)
demo/work/                      the throw-away demo project after the run
```

## Next steps (the rest of the "own world" idea)

- A real approval flow (ask the human, remember choices) and smarter policy presets.
- OS-level enforcement: Windows AppContainer / restricted token / Windows Sandbox for
  the agent process, so a kill race can never be lost.
- Tamper-evident audit log (hash chain, restricted folder, event log) and multiple
  agents/workspaces.
- Tray UI / notifications for the always-on guard; auto-detect agents launched with
  unusual image names or inside editors without `--include-editors`.
- Smarter scan: dependency CVE check, Semgrep-style rules, tests + fix suggestions.
- Linux/macOS, a tray UI, alert notifications.
- Better undo: full backups, git integration, per-action revert.
