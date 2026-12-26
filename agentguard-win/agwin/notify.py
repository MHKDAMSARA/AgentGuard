"""Best-effort Windows toast notification via PowerShell + WinRT (no extra packages)."""
from __future__ import annotations

import os
import subprocess

from . import state, tools

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _q(s) -> str:
    return str(s).replace("'", "''").replace("\r", " ").replace("\n", " ")[:400]


def toast(title: str, message: str, timeout: int = 10) -> bool:
    """Show a Windows toast. Returns True when PowerShell accepted it (best effort)."""
    if os.name != "nt":
        return False
    try:
        home = state.ensure_dirs()
        script = home / "toast.ps1"
        content = (
            "$ErrorActionPreference = 'Stop'\r\n"
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\r\n"
            "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)\r\n"
            "$texts = $template.GetElementsByTagName('text')\r\n"
            "$texts.Item(0).AppendChild($template.CreateTextNode('" + _q(title) + "')) | Out-Null\r\n"
            "$texts.Item(1).AppendChild($template.CreateTextNode('" + _q(message) + "')) | Out-Null\r\n"
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($template)\r\n"
            "$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'\r\n"
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)\r\n"
        )
        script.write_text(content, encoding="utf-8")
        r = subprocess.run(
            [tools.system("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(script)],
            capture_output=True, timeout=timeout, creationflags=_CREATE_NO_WINDOW,
        )
        if r.returncode == 0:
            return True
        # Fallback for unpackaged processes (WinRT toast says "no package identity"):
        # a classic WinForms balloon tip in the notification area.
        fallback = (
            "Add-Type -AssemblyName System.Windows.Forms\r\n"
            "Add-Type -AssemblyName System.Drawing\r\n"
            "$n = New-Object System.Windows.Forms.NotifyIcon\r\n"
            "$n.Icon = [System.Drawing.SystemIcons]::Information\r\n"
            "$n.BalloonTipTitle = '" + _q(title) + "'\r\n"
            "$n.BalloonTipText = '" + _q(message) + "'\r\n"
            "$n.Visible = $true\r\n"
            "$n.ShowBalloonTip(4000)\r\n"
            "Start-Sleep -Milliseconds 4500\r\n"
            "$n.Dispose()\r\n"
        )
        script.write_text(fallback, encoding="utf-8")
        r2 = subprocess.run(
            [tools.system("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(script)],
            capture_output=True, timeout=max(timeout, 15), creationflags=_CREATE_NO_WINDOW,
        )
        return r2.returncode == 0
    except Exception:
        return False
