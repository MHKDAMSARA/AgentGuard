# Builds dist\AgentGuardSetup.exe. Needs: pip install -r packaging\requirements.txt
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
foreach ($spec in 'agentguard', 'setup') {
    python -m PyInstaller --noconfirm --log-level WARN --distpath dist --workpath .pybuild "packaging\$spec.spec"
    if ($LASTEXITCODE -ne 0) { throw "build failed: $spec" }
}
Get-Item dist\AgentGuardSetup.exe
