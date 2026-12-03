<#
.SYNOPSIS
    ZuesScan in the notification area: its state at a glance, and a menu to use it.

.DESCRIPTION
    The icon's dot says the state, checked every few seconds in the background:
        grey    Docker or ZuesScan is not running
        orange  starting, or the dashboard does not answer as it should
        green   running, nothing scanned right now
        blue    a scan runs (the tooltip names its target; "+N waiting" for the queue)
    A balloon tells when a scan starts and ends, and when ZuesScan is ready.

    Menu: Open dashboard (also a double click), Start ZuesScan, Stop ZuesScan, Show logs,
    Start with Windows (a shortcut in the Startup folder), Exit. Start and Stop run the
    same scripts as the icons; the tray itself never changes ZuesScan.

    One tray per Compose project: a second one exits at once.

.PARAMETER Probe
    No icon: check the state once, print it as JSON and exit (scripts and tests).

.PARAMETER Project
    Docker Compose project name (default zues-scan, as in compose.yaml).
#>
[CmdletBinding()]
param(
    [switch]$Probe,
    [string]$Project = 'zues-scan',
    [int]$IntervalSeconds = 10
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Here = $PSScriptRoot
$Root = Split-Path (Split-Path $Here -Parent) -Parent
$ComposeFile = Join-Path $Root 'compose.yaml'
$Url = 'http://127.0.0.1:8000'
$MutexName = "Local\ZuesScanTray-$Project"

# State -> the colour of the icon's dot, and how the tooltip and menu say it.
$StateColors = @{
    'docker-off' = '#8a8f98'; 'stopped' = '#8a8f98'; 'starting' = '#f59e0b';
    'unhealthy' = '#f59e0b'; 'running' = '#22c55e'; 'scanning' = '#3b82f6'
}

function Read-ComposePs {
    <# `docker compose ps --format json`: one object per line (Compose 2.21+) or one
       array (older). Returns the containers' service, state and health. #>
    param([string[]]$Lines)
    $containers = @()
    foreach ($line in $Lines) {
        $text = "$line".Trim()
        if (-not $text) { continue }
        # Windows PowerShell 5.1 passes a JSON array on as one object: unrolled here.
        foreach ($c in @(ConvertFrom-Json $text | ForEach-Object { $_ })) {
            $health = ''
            if ($c.PSObject.Properties['Health'] -and $c.Health) { $health = "$($c.Health)" }
            $containers += [pscustomobject]@{
                Service = "$($c.Service)"; State = "$($c.State)"; Health = $health
            }
        }
    }
    return ,$containers
}

function Get-ZuesState {
    <# The tray's state from what Docker says: is Docker up, the project's containers
       (Read-ComposePs), and `zues jobs --active --json` (text; empty when not asked). #>
    param([bool]$DockerUp, [object[]]$Containers, [string]$JobsJson)
    $s = [pscustomobject]@{ State = ''; Text = ''; Running = @(); Waiting = 0 }
    if (-not $DockerUp) {
        $s.State = 'docker-off'; $s.Text = 'Docker is not running'
        return $s
    }
    $web = @($Containers | Where-Object { $_.Service -eq 'web' }) | Select-Object -First 1
    if ($null -eq $web -or $web.State -ne 'running') {
        if ($null -ne $web -and $web.State -eq 'restarting') {
            $s.State = 'unhealthy'; $s.Text = 'the dashboard keeps restarting: see the logs'
        } else {
            $s.State = 'stopped'; $s.Text = 'stopped'
        }
        return $s
    }
    if ($web.Health -eq 'starting') {
        $s.State = 'starting'; $s.Text = 'starting'
        return $s
    }
    if ($web.Health -eq 'unhealthy') {
        $s.State = 'unhealthy'; $s.Text = 'the dashboard does not answer: see the logs'
        return $s
    }
    $jobs = @()
    if ($JobsJson -and $JobsJson.Trim()) { $jobs = @(ConvertFrom-Json $JobsJson | ForEach-Object { $_ }) }
    $jobs = @($jobs | Where-Object { $null -ne $_ })
    $s.Running = @($jobs | Where-Object { $_.status -eq 'started' } | ForEach-Object { "$($_.target)" })
    $s.Waiting = @($jobs | Where-Object { $_.status -ne 'started' }).Count
    if ($s.Running.Count -gt 0) {
        $s.State = 'scanning'
        $s.Text = 'scanning ' + ($s.Running -join ', ')
    } else {
        $s.State = 'running'; $s.Text = 'running'
    }
    if ($s.Waiting -gt 0) { $s.Text += " (+$($s.Waiting) waiting)" }
    return $s
}

function Invoke-Docker {
    <# Run docker; its exit code and output (stdout only), without a console window. #>
    param([string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & docker @Arguments 2>$null | ForEach-Object { "$_" }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Lines = @($out) }
    } finally {
        $ErrorActionPreference = $old
    }
}

function Get-ZuesProbe {
    <# Ask Docker: the state now (Get-ZuesState). Slow (a second or two): run in the
       background by the tray. #>
    param([string]$ComposeFile, [string]$Project)
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        return Get-ZuesState -DockerUp $false -Containers @() -JobsJson ''
    }
    if ((Invoke-Docker @('info', '--format', '{{.ServerVersion}}')).Code -ne 0) {
        return Get-ZuesState -DockerUp $false -Containers @() -JobsJson ''
    }
    $compose = @('compose', '-f', $ComposeFile, '-p', $Project)
    $ps = Invoke-Docker ($compose + @('ps', '--all', '--format', 'json'))
    $containers = Read-ComposePs $ps.Lines
    $jobs = ''
    $web = @($containers | Where-Object { $_.Service -eq 'web' -and $_.State -eq 'running' })
    if ($web.Count -gt 0) {
        $answer = Invoke-Docker ($compose + @('exec', '-T', 'web', 'zues', 'jobs', '--active', '--json'))
        if ($answer.Code -eq 0) { $jobs = $answer.Lines -join "`n" }
    }
    return Get-ZuesState -DockerUp $true -Containers $containers -JobsJson $jobs
}

function Get-StateChange {
    <# What to tell in a balloon when the state goes from $Old to $New, or $null. #>
    param([object]$Old, [object]$New)
    if ($null -eq $Old) { return $null }  # the first look: nothing changed yet
    $started = @($New.Running | Where-Object { $Old.Running -notcontains $_ })
    $ended = @($Old.Running | Where-Object { $New.Running -notcontains $_ })
    $alive = $New.State -eq 'running' -or $New.State -eq 'scanning'
    if ($started.Count -gt 0) { return 'Scan started: ' + ($started -join ', ') }
    if ($ended.Count -gt 0 -and $alive) {
        return 'Scan finished: ' + ($ended -join ', ') + '. The results are on the dashboard.'
    }
    if ($alive -and -not ($Old.State -eq 'running' -or $Old.State -eq 'scanning')) {
        return "ZuesScan is ready: $Url"
    }
    return $null
}

function New-StatusIcon {
    <# ZuesScan's icon at the tray's size with a coloured dot in the corner. #>
    param([string]$IconPath, [string]$Color, [int]$Size)
    $base = New-Object System.Drawing.Icon($IconPath, $Size, $Size)
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = 'AntiAlias'
        $g.DrawIcon($base, (New-Object System.Drawing.Rectangle(0, 0, $Size, $Size)))
        $d = [Math]::Max(6, [int][Math]::Round($Size * 0.5))
        $edge = [Math]::Max(1, [int][Math]::Round($Size / 16))
        $x = $Size - $d
        $fill = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml($Color))
        $ring = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 15, 23, 42))
        $g.FillEllipse($ring, $x, $x, $d, $d)
        $g.FillEllipse($fill, $x + $edge, $x + $edge, $d - 2 * $edge, $d - 2 * $edge)
    } finally {
        $g.Dispose()
        $base.Dispose()
    }
    return [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}

function Get-StartupShortcut {
    return Join-Path ([Environment]::GetFolderPath('Startup')) 'ZuesScan Tray.lnk'
}

function Set-StartWithWindows {
    <# The tray at sign-in: a shortcut in the user's Startup folder, or none. #>
    param([bool]$On)
    $path = Get-StartupShortcut
    if (-not $On) {
        if (Test-Path $path) { Remove-Item $path }
        return
    }
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $link.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $Here 'ZuesScan-Tray.ps1')`""
    $link.WorkingDirectory = $Root
    $link.IconLocation = "$(Join-Path $Here 'zues.ico'),0"
    $link.WindowStyle = 7  # minimised: no window flashes up at sign-in
    $link.Description = 'ZuesScan in the notification area'
    $link.Save()
}

function Start-Script {
    <# Run one of this folder's scripts in its own PowerShell window (Start, Stop). #>
    param([string]$Name, [string[]]$More = @())
    $file = Join-Path $Here $Name
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`"") + $More
    Start-Process powershell.exe -ArgumentList $arguments -WorkingDirectory $Root
}

function Show-Logs {
    $command = "`$Host.UI.RawUI.WindowTitle = 'ZuesScan - logs'; " +
        "docker compose -f '$ComposeFile' -p '$Project' logs --follow --tail 200"
    Start-Process powershell.exe -ArgumentList @('-NoProfile', '-NoExit', '-Command', $command) `
        -WorkingDirectory $Root
}

function Start-ZuesTray {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $created = $false
    $mutex = New-Object System.Threading.Mutex($true, $MutexName, [ref]$created)
    if (-not $created) { return }  # a tray for this project runs already

    $size = [System.Windows.Forms.SystemInformation]::SmallIconSize.Width
    $iconPath = Join-Path $Here 'zues.ico'
    $icons = @{}
    foreach ($k in $StateColors.Keys) { $icons[$k] = New-StatusIcon $iconPath $StateColors[$k] $size }

    $tray = New-Object System.Windows.Forms.NotifyIcon
    $tray.Icon = $icons['stopped']
    $tray.Text = 'ZuesScan: checking...'
    $tray.Visible = $true

    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $status = $menu.Items.Add('ZuesScan: checking...')
    $status.Enabled = $false
    [void]$menu.Items.Add('-')
    $open = $menu.Items.Add('Open dashboard')
    $open.Font = New-Object System.Drawing.Font($open.Font, [System.Drawing.FontStyle]::Bold)
    $start = $menu.Items.Add('Start ZuesScan')
    $stop = $menu.Items.Add('Stop ZuesScan')
    $logs = $menu.Items.Add('Show logs')
    [void]$menu.Items.Add('-')
    $boot = New-Object System.Windows.Forms.ToolStripMenuItem('Start with Windows')
    $boot.CheckOnClick = $true
    $boot.Checked = Test-Path (Get-StartupShortcut)
    [void]$menu.Items.Add($boot)
    $quit = $menu.Items.Add('Exit')
    $tray.ContextMenuStrip = $menu

    $open.Add_Click({ Start-Process $Url })
    $tray.Add_DoubleClick({ Start-Process $Url })
    $start.Add_Click({ Start-Script 'ZuesScan.ps1' @('-Project', $Project) })
    $stop.Add_Click({ Start-Script 'Stop-ZuesScan.ps1' @('-Project', $Project) })
    $logs.Add_Click({ Show-Logs })
    $boot.Add_Click({ Set-StartWithWindows $boot.Checked })
    $quit.Add_Click({ [System.Windows.Forms.Application]::Exit() })

    # The probe runs in a background runspace (it takes a second or two); a UI timer
    # picks its answer up, so the menu never freezes.
    $script = Join-Path $Here 'ZuesScan-Tray.ps1'
    $job = @{ PS = $null; Handle = $null; Last = $null; Next = [DateTime]::MinValue }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 500
    $timer.Add_Tick({
        if ($null -ne $job.Handle) {
            if (-not $job.Handle.IsCompleted) { return }
            $now = $null
            try { $now = @($job.PS.EndInvoke($job.Handle)) | Select-Object -Last 1 } catch { }
            $job.PS.Dispose()
            $job.PS = $null
            $job.Handle = $null
            $job.Next = (Get-Date).AddSeconds($IntervalSeconds)
            if ($null -eq $now) { return }
            $tray.Icon = $icons[$now.State]
            $tip = "ZuesScan: $($now.Text)"
            if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 60) + '...' }
            $tray.Text = $tip
            $status.Text = "ZuesScan: $($now.Text)"
            $alive = $now.State -eq 'running' -or $now.State -eq 'scanning'
            $open.Enabled = $alive
            $start.Enabled = $now.State -ne 'running' -and $now.State -ne 'scanning'
            $stop.Enabled = $now.State -ne 'stopped' -and $now.State -ne 'docker-off'
            $logs.Enabled = $now.State -ne 'docker-off'
            $news = Get-StateChange $job.Last $now
            if ($news) { $tray.ShowBalloonTip(5000, 'ZuesScan', $news, 'Info') }
            $job.Last = $now
            return
        }
        if ((Get-Date) -lt $job.Next) { return }
        $ps = [powershell]::Create()
        [void]$ps.AddScript(
            "param(`$s, `$f, `$p) . `$s; Get-ZuesProbe -ComposeFile `$f -Project `$p"
        ).AddArgument($script).AddArgument($ComposeFile).AddArgument($Project)
        $job.PS = $ps
        $job.Handle = $ps.BeginInvoke()
    })
    $timer.Start()

    try {
        [System.Windows.Forms.Application]::Run()
    } finally {
        $timer.Stop()
        $tray.Visible = $false
        $tray.Dispose()
        foreach ($i in $icons.Values) { $i.Dispose() }
        $mutex.ReleaseMutex()
        $mutex.Dispose()
    }
}

# Dot-sourced (tests, the tray's own background probe): define the functions only.
if ($MyInvocation.InvocationName -ne '.') {
    if ($Probe) {
        Get-ZuesProbe -ComposeFile $ComposeFile -Project $Project | ConvertTo-Json -Compress
    } else {
        Start-ZuesTray
    }
}
