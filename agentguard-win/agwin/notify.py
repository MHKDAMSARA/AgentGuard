from __future__ import annotations

import os
import re
import subprocess

from . import state, tools

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _line(s) -> str:
    return re.sub(r"[\x00-\x1f]", " ", str(s))[:400]


def toast(title: str, message: str, timeout: int = 10) -> bool:
    if os.name != "nt":
        return False
    try:
        home = state.ensure_dirs()
        script = home / "toast.ps1"
        env = dict(os.environ, AG_TOAST_TITLE=_line(title), AG_TOAST_TEXT=_line(message))
        content = (
            "$ErrorActionPreference = 'Stop'\r\n"
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\r\n"
            "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)\r\n"
            "$texts = $template.GetElementsByTagName('text')\r\n"
            "$texts.Item(0).AppendChild($template.CreateTextNode($env:AG_TOAST_TITLE)) | Out-Null\r\n"
            "$texts.Item(1).AppendChild($template.CreateTextNode($env:AG_TOAST_TEXT)) | Out-Null\r\n"
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($template)\r\n"
            "$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'\r\n"
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)\r\n"
        )
        script.write_text(content, encoding="utf-8")
        r = subprocess.run(
            [tools.system("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(script)],
            capture_output=True, timeout=timeout, creationflags=_CREATE_NO_WINDOW, env=env,
        )
        if r.returncode == 0:
            return True
        fallback = (
            "Add-Type -AssemblyName System.Windows.Forms\r\n"
            "Add-Type -AssemblyName System.Drawing\r\n"
            "$n = New-Object System.Windows.Forms.NotifyIcon\r\n"
            "$n.Icon = [System.Drawing.SystemIcons]::Information\r\n"
            "$n.BalloonTipTitle = $env:AG_TOAST_TITLE\r\n"
            "$n.BalloonTipText = $env:AG_TOAST_TEXT\r\n"
            "$n.Visible = $true\r\n"
            "$n.ShowBalloonTip(4000)\r\n"
            "Start-Sleep -Milliseconds 4500\r\n"
            "$n.Dispose()\r\n"
        )
        script.write_text(fallback, encoding="utf-8")
        r2 = subprocess.run(
            [tools.system("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(script)],
            capture_output=True, timeout=max(timeout, 15), creationflags=_CREATE_NO_WINDOW, env=env,
        )
        return r2.returncode == 0
    except Exception:
        return False
