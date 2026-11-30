<#
.SYNOPSIS
    Put ZuesScan icons on the Desktop and in the Start menu (or take them away).

.DESCRIPTION
    Desktop:     ZuesScan
    Start menu:  ZuesScan\ZuesScan, ZuesScan\Stop ZuesScan

    Each icon runs a script of this folder with Windows PowerShell, for that one process
    with -ExecutionPolicy Bypass (the machine's policy is not changed). No administrator
    rights: the icons are the current user's. Run it again after moving the folder.

.PARAMETER Uninstall
    Remove the icons. ZuesScan's data (Docker volumes) is not touched.
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [string]$Desktop = [Environment]::GetFolderPath('Desktop'),
    [string]$Programs = [Environment]::GetFolderPath('Programs')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Here = $PSScriptRoot
$Root = Split-Path (Split-Path $Here -Parent) -Parent
$Menu = Join-Path $Programs 'ZuesScan'
$PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Icon = Join-Path $Here 'zues.ico'

$Shortcuts = @(
    @{ Path = (Join-Path $Desktop 'ZuesScan.lnk'); Script = 'ZuesScan.ps1';
       Description = 'Start ZuesScan and open its dashboard' },
    @{ Path = (Join-Path $Menu 'ZuesScan.lnk'); Script = 'ZuesScan.ps1';
       Description = 'Start ZuesScan and open its dashboard' },
    @{ Path = (Join-Path $Menu 'Stop ZuesScan.lnk'); Script = 'Stop-ZuesScan.ps1';
       Description = 'Stop ZuesScan (its data is kept)' }
)

if ($Uninstall) {
    foreach ($s in $Shortcuts) {
        if (Test-Path $s.Path) { Remove-Item $s.Path; Write-Host "removed  $($s.Path)" }
    }
    if ((Test-Path $Menu) -and -not (Get-ChildItem $Menu)) { Remove-Item $Menu }
    exit 0
}

if (-not (Test-Path (Join-Path $Root 'compose.yaml'))) {
    throw "compose.yaml not found in $($Root): run this script from launcher\windows of a ZuesScan checkout"
}
New-Item -ItemType Directory -Force -Path $Menu | Out-Null
$shell = New-Object -ComObject WScript.Shell
foreach ($s in $Shortcuts) {
    $link = $shell.CreateShortcut($s.Path)
    $link.TargetPath = $PowerShell
    $link.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Here $s.Script)`""
    $link.WorkingDirectory = $Root
    $link.IconLocation = "$Icon,0"
    $link.Description = $s.Description
    $link.Save()
    Write-Host "created  $($s.Path)"
}
Write-Host ''
Write-Host 'Double-click ZuesScan on the Desktop to start it. Needs Docker Desktop.'
