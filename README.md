# AgentGuard

AgentGuard watches the AI coding agents on your Windows PC and stops dangerous actions:
deleting folders, reading keys and `.env` files, downloading and running unknown programs.

Install it once. It runs in the background and starts with Windows. You keep using Claude
Code, Copilot or another agent as you always do, in VS Code or a terminal.

![The AgentGuard window: a blocked delete and a blocked website, each with an Allow button](agentguard-win/docs/app.png)

## Install

1. Download `AgentGuardSetup.exe` from [Releases](https://github.com/MHKDAMSARA/AgentGuard/releases).
2. Open it. Windows may show an "unknown publisher" warning, because the file is not signed yet.
3. Use your AI agent as usual.

It installs for your account only and needs no administrator rights. Remove it under
Windows Settings > Apps. To build the installer yourself, see
[Install it once](agentguard-win/README.md#install-it-once-then-work-as-usual).

## What each agent gets

| Agent | Protection |
|---|---|
| Claude Code (terminal and VS Code) | Every command, file and web call is checked **before** it runs |
| opencode, started with `ag run` | The same check, through a plugin |
| Copilot, Codex, Antigravity, Gemini CLI, Aider and others | Their processes are watched; a dangerous command is ended just **after** it starts |

## What happens to a dangerous action

- **Blocked:** recursive deletes, secret files, unknown websites, password-stealing tools,
  and attempts to switch AgentGuard off. This includes commands disguised with quotes,
  variables or base64.
- **You are asked** (Claude Code): writing outside the project, opening an unknown page, or
  running a script file that contains a dangerous command.
- **Noted:** installing packages, registry changes and similar.

If something is blocked by mistake, press **Allow** next to it in the AgentGuard window.
**Remove** undoes that.

## What it cannot do

AgentGuard is an extra layer, not a sandbox. It runs with your own rights and recognises
dangerous text, so an agent that really tries can still find a way around it. For agents
without a check beforehand, a very fast command can finish before it is stopped. MCP tools
are not checked. If you need a hard boundary, use a virtual machine.

Everything stays on your PC: AgentGuard has no account and sends nothing to a server.

## More

- [Windows guide](agentguard-win/README.md): all commands, rules and settings
- [Linux sandbox demo](docs/linux-demo.md): the earlier Go version for Linux, with its
  setup and troubleshooting
