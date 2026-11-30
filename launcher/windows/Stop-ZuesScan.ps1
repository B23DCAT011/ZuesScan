<#
.SYNOPSIS
    Stop ZuesScan: what the "Stop ZuesScan" icon runs.

.DESCRIPTION
    docker compose stop: the containers stop, every volume (scan data, Redis's queue,
    secrets) stays. "ZuesScan" starts it again with everything as it was. Docker Desktop
    keeps running; quit it from its tray icon if it is no longer needed.
#>
[CmdletBinding()]
param(
    [switch]$Unattended,
    [string]$Project = 'zues-scan'
)

Set-StrictMode -Version 2.0
$Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$ComposeFile = Join-Path $Root 'compose.yaml'

function Show-Result {
    param([string]$Text, [string]$Kind)
    Write-Host $Text
    if ($Unattended) { return }
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Text, 'ZuesScan', 'OK', $Kind)
}

$Host.UI.RawUI.WindowTitle = 'ZuesScan - stopping'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Show-Result 'Docker is not installed or not on PATH: nothing to stop.' 'Warning'
    exit 1
}
& docker ps 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Show-Result 'Docker is not running, so ZuesScan is not running either.' 'Information'
    exit 0
}
Write-Host 'Stopping ZuesScan (data is kept)...'
& docker compose -f $ComposeFile -p $Project stop
if ($LASTEXITCODE -ne 0) {
    Show-Result "docker compose stop failed (exit code $LASTEXITCODE)." 'Error'
    exit 1
}
Show-Result 'ZuesScan is stopped. Its data is kept; start it again with the ZuesScan icon.' 'Information'
