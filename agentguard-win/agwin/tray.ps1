Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$agHome = $env:AG_HOME
if ([string]::IsNullOrWhiteSpace($agHome)) { $agHome = Join-Path $env:USERPROFILE ".agentguard-win" }
$pauseFile = Join-Path $agHome "guard.paused"

$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = [System.Drawing.SystemIcons]::Shield
$icon.Text = "AgentGuard-W"
$icon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$dash = New-Object System.Windows.Forms.ToolStripMenuItem
$dash.Text = "Open dashboard"
$dash.Add_Click({
    try {
        $url = [string](Get-Content -Raw -Encoding UTF8 (Join-Path $agHome "active.json") | ConvertFrom-Json).url
        if ($url -notmatch '^http://127\.0\.0\.1:\d+/') { throw "no dashboard" }
        Start-Process $url
    } catch {
        $icon.ShowBalloonTip(2000, "AgentGuard-W", "The guard is not running", "Info")
    }
})
[void]$menu.Items.Add($dash)

$pause = New-Object System.Windows.Forms.ToolStripMenuItem
$pause.Text = "Pause guard"
$pause.Add_Click({
    New-Item -ItemType Directory -Force -Path $agHome | Out-Null
    Set-Content -Path $pauseFile -Value "paused"
    $icon.ShowBalloonTip(2000, "AgentGuard-W", "Guard paused", "Info")
})
[void]$menu.Items.Add($pause)

$resume = New-Object System.Windows.Forms.ToolStripMenuItem
$resume.Text = "Resume guard"
$resume.Add_Click({
    if (Test-Path $pauseFile) { Remove-Item $pauseFile -Force }
    $icon.ShowBalloonTip(2000, "AgentGuard-W", "Guard resumed", "Info")
})
[void]$menu.Items.Add($resume)

[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$exit = New-Object System.Windows.Forms.ToolStripMenuItem
$exit.Text = "Exit tray"
$exit.Add_Click({
    $icon.Visible = $false
    [System.Windows.Forms.Application]::Exit()
    [Environment]::Exit(0)
})
[void]$menu.Items.Add($exit)

$icon.ContextMenuStrip = $menu
$icon.ShowBalloonTip(2000, "AgentGuard-W", "Tray helper running - right click for menu", "Info")

while ($true) {
    [System.Windows.Forms.Application]::DoEvents()
    Start-Sleep -Milliseconds 150
}
