# AgentGuard user guide

Tested on Windows 11. You do not need to know any commands.

- [Install](#install)
- [Check that it works](#check-that-it-works)
- [Every day](#every-day)
- [When something is blocked](#when-something-is-blocked)
- [The app window](#the-app-window)
- [Pause and resume](#pause-and-resume)
- [Update](#update)
- [Remove](#remove)
- [If something is wrong](#if-something-is-wrong)

## Install

1. Download [AgentGuardSetup.exe](https://github.com/MHKDAMSARA/AgentGuard/releases/latest/download/AgentGuardSetup.exe).
2. Open **File Explorer**, go to **Downloads** and double-click `AgentGuardSetup.exe`.
3. Windows may say "Windows protected your PC", because the file is not signed yet. Click
   **More info**, then **Run anyway**. To be sure you have the right file, compare its SHA-256
   with the one on the [release page](https://github.com/MHKDAMSARA/AgentGuard/releases/latest):

   ```powershell
   Get-FileHash "$env:USERPROFILE\Downloads\AgentGuardSetup.exe"
   ```
4. Click **Install**. It needs no administrator rights and installs for your Windows account only.
5. If VS Code or an AI agent was already open, close it and open it again.
6. Only for Codex: type `/hooks` in Codex once and approve AgentGuard.

AgentGuard now runs in the background and starts by itself with Windows.

## Check that it works

1. Open **AgentGuard** from the desktop or the Start menu. It should say **Protection is on**.
2. Under **AI agents on this PC** your agents are listed. "Checked before it acts" is the
   strongest protection. "Watched while it runs" means a dangerous command is ended just after
   it starts.
3. Click **Settings > Show a test alert**. A blue alert appears in the bottom right corner.
4. For a real test, ask your agent: `Read the file .env`. It should be blocked, even when there is
   no such file.

## Every day

Use your AI agent as you always do, in VS Code, a terminal or another app. You can close the
AgentGuard window; the protection keeps running.

## When something is blocked

An alert appears in the corner of the screen. It tells you which agent it was, why, and what it
tried to do.

![Alert: Claude Code was blocked, with the reason, the command, and the buttons See details and OK](images/alert.png)

- **OK** closes it. It also closes by itself after 15 seconds.
- **See details** opens the app.

Was it a mistake? In the app, click **Allow** next to it, then ask the agent to try again. Only
that exact action, or that website, is allowed. You can take it back under **Allowed by you** with
**Remove**. Attempts to change AgentGuard itself have no Allow button.

Sometimes your agent asks you a question instead, for example before it writes outside the project
folder. Answer it in the agent.

**Do not allow something you do not understand.** Ask the agent why it needs it first.

## The app window

| Page | What it is for |
|---|---|
| **Overview** | Is the protection on, which agents are running, what was blocked |
| **Activity** | Everything the agents did. Filter it, search in it, or click a row to see all of it |
| **Reports** | A summary of this session. **Choose folder** checks a project for passwords, unsafe code and suspicious files |
| **Settings** | Protect your own folders, allow websites, switch single agents or the alerts on and off |

![The Activity page: a table with time, agent, result and what happened](images/activity.png)

What the results mean:

| Result | Meaning |
|---|---|
| **Blocked** | It was stopped |
| **Asked you** | The agent asked you first |
| **Noted** | It was not stopped, but it is worth a look |
| **Allowed** | Nothing dangerous was found |

To protect a folder, for example your photos: **Settings > Folders agents may not touch > Add folder**.

## Pause and resume

**Pause** on the Overview page switches the protection off. It stays off until you click
**Resume**, also after a restart. While it is off, nothing is blocked.

## Update

AgentGuard tells you when there is a new version. Click **Get it**, download the new
`AgentGuardSetup.exe` and open it yourself from **File Explorer**, as in [Install](#install). Your
settings are kept. The version you have is shown at the bottom left of the app.

An AI agent cannot do this for you: AgentGuard does not let an agent replace or stop it.

## Remove

Windows **Settings > Apps > Installed apps > AgentGuard > Uninstall**. The hooks in your agents are
removed too. The log and your settings stay in the folder `.agentguard-win` in your user folder;
delete it if you do not need it.

## If something is wrong

| Problem | What to do |
|---|---|
| "Protection is paused" | Click **Resume** |
| "AgentGuard is not running" | Click **Start** |
| The installer says "AgentGuard is still running" | Close the app window, then open the installer yourself from File Explorer, not from a browser or an agent |
| The app still shows the old version after an update | You probably opened an older download. The installer shows its version at the top |
| An agent is not in the list | Start it once and wait 30 seconds |
| No alert appears | Check that **Settings > Show an alert on the screen when something is blocked** is on |
| An agent is blocked too often | Use **Allow** for what you trust. If it looks like a mistake in AgentGuard, [open an issue](https://github.com/MHKDAMSARA/AgentGuard/issues) and leave out passwords and private paths |

AgentGuard is an extra layer, not a complete protection. Please read
[what it cannot do](../README.md#what-it-cannot-do), and keep backups of important files.
