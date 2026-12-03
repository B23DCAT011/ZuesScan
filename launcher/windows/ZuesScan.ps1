<#
.SYNOPSIS
    Start ZuesScan and open its dashboard: what the ZuesScan icon runs.

.DESCRIPTION
    1. Docker: not installed -> say where to get it; installed but not running -> start
       Docker Desktop and wait for it.
    2. docker compose up -d (with --build, so the image matches this checkout; a released
       image instead when ZUES_IMAGE is set).
    3. Wait until the dashboard answers.
    4. First start only: make an admin token and show it once, in a window, to copy.
    5. Open the dashboard in the browser, and put the tray icon (ZuesScan-Tray.ps1) in the
       notification area unless it is there already.

    Data stays in Docker volumes; "Stop ZuesScan" (Stop-ZuesScan.ps1) stops the service
    without deleting anything.

.PARAMETER Unattended
    No windows, no pause, no browser: messages go to the console and the first admin's
    token is printed there (for scripts and tests).

.PARAMETER Project
    Docker Compose project name (default zues-scan, as in compose.yaml).
#>
[CmdletBinding()]
param(
    [switch]$Unattended,
    [string]$Project = 'zues-scan',
    [int]$DockerWaitSeconds = 300,
    [int]$WebWaitSeconds = 900
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$ComposeFile = Join-Path $Root 'compose.yaml'
$Url = 'http://127.0.0.1:8000'
$DockerDownload = 'https://docs.docker.com/desktop/setup/install/windows-install/'

function ConvertTo-ZuesName {
    <# A Windows user name as a ZuesScan token name: [a-z0-9][a-z0-9_-]{0,63}.
       Accents go first ("Duc Anh" from the Vietnamese spelling), the rest becomes '-'. #>
    param([string]$Name)
    $plain = $Name.Replace([char]0x0111, 'd').Replace([char]0x0110, 'D')  # d with stroke
    $plain = -join ($plain.Normalize([Text.NormalizationForm]::FormD).ToCharArray() |
        Where-Object { [Globalization.CharUnicodeInfo]::GetUnicodeCategory($_) -ne 'NonSpacingMark' })
    $n = ($plain.ToLowerInvariant() -replace '[^a-z0-9_-]+', '-').Trim('-', '_')
    if ($n.Length -gt 64) { $n = $n.Substring(0, 64).TrimEnd('-', '_') }
    if ($n -notmatch '^[a-z0-9]') { $n = 'admin' }
    return $n
}

function Get-TokenFromOutput {
    <# The token line of `zues user add`: the line after "... (shown once, keep it secret):". #>
    param([string[]]$Lines)
    for ($i = 0; $i -lt $Lines.Count - 1; $i++) {
        if ($Lines[$i] -match 'shown once') { return $Lines[$i + 1].Trim() }
    }
    return $null
}

function Test-HasAdmin {
    <# Whether `zues user list` shows an admin token (service.toml's or the dashboard's). #>
    param([string[]]$Lines)
    foreach ($line in ($Lines | Select-Object -Skip 1)) {
        $cols = $line -split '\s+'
        if ($cols.Count -ge 2 -and $cols[1] -eq 'admin') { return $true }
    }
    return $false
}

function Show-Message {
    param([string]$Text, [string]$Kind = 'Information')
    Write-Host $Text
    if ($Unattended) { return }
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Text, 'ZuesScan', 'OK', $Kind)
}

function Stop-WithError {
    param([string]$Text, [string]$Link)
    Write-Host "ERROR: $Text" -ForegroundColor Red
    if (-not $Unattended) {
        Add-Type -AssemblyName System.Windows.Forms
        if ($Link) {
            $answer = [System.Windows.Forms.MessageBox]::Show(
                "$Text`n`nOpen the download page?", 'ZuesScan', 'YesNo', 'Error')
            if ($answer -eq 'Yes') { Start-Process $Link }
        } else {
            [void][System.Windows.Forms.MessageBox]::Show($Text, 'ZuesScan', 'OK', 'Error')
            Read-Host 'Press Enter to close' | Out-Null
        }
    }
    exit 1
}

function Invoke-Native {
    <# Run a program; return its exit code and output (stdout and stderr) as text. #>
    param([string]$File, [string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'  # Windows PowerShell turns stderr lines into errors
    try {
        $out = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Lines = @($out) }
    } finally {
        $ErrorActionPreference = $old
    }
}

function Invoke-Compose {
    param([string[]]$Arguments)
    return Invoke-Native 'docker' (@('compose', '-f', $ComposeFile, '-p', $Project) + $Arguments)
}

function Find-Docker {
    <# The docker CLI, also right after an install when PATH is not updated yet. #>
    if (Get-Command docker -ErrorAction SilentlyContinue) { return $true }
    $bin = Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin'
    if (Test-Path (Join-Path $bin 'docker.exe')) {
        $env:PATH = "$bin;$env:PATH"
        return $true
    }
    return $false
}

function Wait-Docker {
    if ((Invoke-Native 'docker' @('ps')).Code -eq 0) { return }
    $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Get-Process 'Docker Desktop' -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path $desktop)) {
            Stop-WithError 'Docker is installed but not running, and Docker Desktop was not found. Start Docker, then ZuesScan again.'
        }
        Write-Host 'Starting Docker Desktop...'
        Start-Process $desktop
    }
    Write-Host -NoNewline 'Waiting for Docker'
    $deadline = (Get-Date).AddSeconds($DockerWaitSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        Write-Host -NoNewline '.'
        if ((Invoke-Native 'docker' @('ps')).Code -eq 0) { Write-Host ' ready'; return }
    }
    Write-Host ''
    Stop-WithError "Docker did not start within $DockerWaitSeconds seconds. Open Docker Desktop, wait until it says it is running, then start ZuesScan again."
}

function Wait-Dashboard {
    Write-Host -NoNewline "Waiting for the dashboard ($Url)"
    $deadline = (Get-Date).AddSeconds($WebWaitSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest "$Url/healthz" -UseBasicParsing -TimeoutSec 3
            if ($r.StatusCode -eq 200) { Write-Host ' ready'; return }
        } catch { }
        Start-Sleep -Seconds 2
        Write-Host -NoNewline '.'
    }
    Write-Host ''
    Stop-WithError "The dashboard did not answer within $WebWaitSeconds seconds. See: docker compose -p $Project logs web"
}

function Get-LostTokenHint {
    param([string]$Name)
    return "Lost it? Run in $($Root):`n    docker compose exec web zues user rotate $Name"
}

function Show-Token {
    param([string]$Name, [string]$Token)
    if ($Unattended) {
        Write-Host "First admin '$Name'. Token (shown once):"
        Write-Host $Token
        Write-Host (Get-LostTokenHint $Name)
        return
    }
    [void](New-TokenForm $Name $Token).ShowDialog()
}

function New-TokenForm {
    <# The window that shows the first admin's token once, with a Copy button. #>
    param([string]$Name, [string]$Token)
    $hint = Get-LostTokenHint $Name
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'ZuesScan - your admin token'
    $form.Size = New-Object System.Drawing.Size(560, 250)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.TopMost = $true
    $icon = Join-Path $PSScriptRoot 'zues.ico'
    if (Test-Path $icon) { $form.Icon = New-Object System.Drawing.Icon($icon) }

    $label = New-Object System.Windows.Forms.Label
    $label.Text = "ZuesScan made an admin token for '$Name'. It is shown only this once: copy it " +
        "now and keep it somewhere safe (a password manager). Paste it on the dashboard's " +
        "sign-in page.`n`n$hint"
    $label.Location = New-Object System.Drawing.Point(16, 12)
    $label.Size = New-Object System.Drawing.Size(520, 90)

    $box = New-Object System.Windows.Forms.TextBox
    $box.Text = $Token
    $box.ReadOnly = $true
    $box.Font = New-Object System.Drawing.Font('Consolas', 10)
    $box.Location = New-Object System.Drawing.Point(16, 110)
    $box.Size = New-Object System.Drawing.Size(520, 24)

    $copy = New-Object System.Windows.Forms.Button
    $copy.Text = 'Copy'
    $copy.Location = New-Object System.Drawing.Point(336, 160)
    $copy.Size = New-Object System.Drawing.Size(90, 30)
    $copy.Add_Click({
        [System.Windows.Forms.Clipboard]::SetText($Token)
        $copy.Text = 'Copied'
    }.GetNewClosure())

    $done = New-Object System.Windows.Forms.Button
    $done.Text = 'I saved it'
    $done.Location = New-Object System.Drawing.Point(436, 160)
    $done.Size = New-Object System.Drawing.Size(100, 30)
    $done.DialogResult = 'OK'
    $form.AcceptButton = $done

    $form.Controls.AddRange(@($label, $box, $copy, $done))
    return $form
}

function Start-Tray {
    <# The tray icon, unless one runs already for this project (its mutex exists). #>
    $m = $null
    if ([System.Threading.Mutex]::TryOpenExisting("Local\ZuesScanTray-$Project", [ref]$m)) {
        $m.Dispose()
        return
    }
    $tray = Join-Path $PSScriptRoot 'ZuesScan-Tray.ps1'
    Start-Process powershell.exe -WindowStyle Hidden -WorkingDirectory $Root -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
        '-File', "`"$tray`"", '-Project', $Project)
}

function Start-ZuesScan {
    $Host.UI.RawUI.WindowTitle = 'ZuesScan'
    Write-Host "ZuesScan - $Root"

    if (-not (Find-Docker)) {
        Stop-WithError ('ZuesScan runs in Docker, and Docker Desktop is not installed. Install ' +
            'it (free for personal use, education and small companies), start it once, then ' +
            'start ZuesScan again.') $DockerDownload
    }
    Wait-Docker

    if ($env:ZUES_IMAGE) {
        Write-Host "Starting the service (image $env:ZUES_IMAGE)..."
        $up = @('up', '-d')
    } else {
        Write-Host 'Starting the service (the first start builds the image: several minutes)...'
        $up = @('up', '-d', '--build')
    }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & docker compose -f $ComposeFile -p $Project @up  # progress shown as it goes
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($code -ne 0) {
        Stop-WithError "docker compose up failed (exit code $code): see the messages above. Is port 8000 used by another program?"
    }
    Wait-Dashboard

    $users = Invoke-Compose @('exec', '-T', 'web', 'zues', 'user', 'list')
    if ($users.Code -ne 0) {
        Stop-WithError ("Could not list ZuesScan's users:`n" + ($users.Lines -join "`n"))
    }
    if (-not (Test-HasAdmin $users.Lines)) {
        $name = ConvertTo-ZuesName $env:USERNAME
        $made = Invoke-Compose @('exec', '-T', 'web', 'zues', 'user', 'add', $name, '--role', 'admin')
        $token = Get-TokenFromOutput $made.Lines
        if ($made.Code -ne 0 -or -not $token) {
            Stop-WithError ("Could not make the first admin:`n" + ($made.Lines -join "`n"))
        }
        Show-Token $name $token
    }

    Write-Host "ZuesScan is running: $Url"
    if (-not $Unattended) {
        Start-Process $Url
        Start-Tray
    }
}

# Dot-sourced (tests): define the functions only.
if ($MyInvocation.InvocationName -ne '.') { Start-ZuesScan }
