# AgentGuard

AgentGuard watches the AI coding agents on your Windows PC and stops dangerous actions:
deleting folders, reading keys and `.env` files, downloading and running unknown programs.

Install it once. It runs in the background and starts with Windows. You keep using Claude
Code, Copilot or another agent as you always do, in VS Code or a terminal.

![The AgentGuard window: protection is on, the AI agents on this PC, and what was blocked](agentguard-win/docs/app.png)

## Install

1. Download [AgentGuardSetup.exe](https://github.com/MHKDAMSARA/AgentGuard/releases/latest/download/AgentGuardSetup.exe).
2. Double-click it in File Explorer and click **Install**. If Windows warns about an unknown publisher,
   choose **More info > Run anyway**; the file is not signed yet.
3. Open VS Code or your AI agent again if it was already open, and work as usual.

**New here? Read the [user guide](docs/user-guide.md)**: install, test, use, update and remove, step by step.

It installs for your account only and needs no administrator rights. Remove it under
Windows Settings > Apps. To build the installer yourself, see
[Install it once](agentguard-win/README.md#install-it-once-then-work-as-usual).

## What each agent gets

| Agent | Protection |
|---|---|
| Claude Code (terminal and VS Code) | Commands, files, websites and MCP tools are checked **before** they run |
| Copilot, Codex, Antigravity, Gemini CLI, Cursor, Qwen Code, Factory Droid, Devin/Windsurf, Kiro, opencode | The same check, through each agent's own hooks |
| Aider, Goose, Amp, Crush, Cline and others | Their processes are watched; a dangerous command is ended just **after** it starts |

The hook is added by itself when the agent is on your PC. Codex asks you to approve it once:
type `/hooks` in Codex. Only Claude Code has been tested in daily use so far. The other hooks
follow each agent's documentation and pass automatic tests; tell us if one does not work.

## What happens to a dangerous action

- **Blocked:** recursive deletes, secret files, unknown websites, password-stealing tools,
  and attempts to switch AgentGuard off. This includes commands disguised with quotes,
  variables or base64.
- **You are asked**, or it is blocked when the agent cannot ask: writing outside the project,
  or opening an unknown page.
- **You are asked**, or it is only noted when the agent cannot ask: running a script file that
  contains a dangerous command.
- **Noted:** installing packages, registry changes and similar.

When something is blocked, an alert in the corner of the screen tells you which agent it was, why, and
what it tried to do.

If something is blocked by mistake, press **Allow** next to it in the AgentGuard window.
**Remove** undoes that. Under **Settings** you can protect your own folders, allow websites and
switch the check off for a single agent.

## What it cannot do

AgentGuard is an extra layer, not a sandbox. It runs with your own rights and recognises
dangerous text, so an agent that really tries can still find a way around it. For agents
without a check beforehand, a very fast command can finish before it is stopped. For MCP tools
it sees the arguments, not what the tool does with them. If you need a hard boundary, use a virtual machine.

Everything stays on your PC: AgentGuard has no account and sends no data about you. Once a day it
asks GitHub whether there is a newer version; you can switch that off under Settings.

## More

- [User guide](docs/user-guide.md): step by step, without commands
- [Windows guide](agentguard-win/README.md): all commands, rules and settings
- [Linux sandbox demo](docs/linux-demo.md): the earlier Go version for Linux, with its
  setup and troubleshooting

## License

[MIT](LICENSE)
