#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs Printer Monitor as a Windows service.

.DESCRIPTION
    Copies the built files next to this script into an install directory,
    generates .env secrets (encryption key, session secret) on first
    install, registers the "PrinterMonitor" Windows service (via the app's
    own `service install`, which talks to the Service Control Manager
    directly -- see src/winservice.rs), creates a first Manager account if
    none exists yet, starts the service, schedules a poll every 5 minutes
    (the "PrinterMonitorPoll" scheduled task), and -- because the generated
    secrets and the first admin password cannot be recovered once this
    window closes -- prints them at the end so you can copy them somewhere
    safe (also saved to <install dir>\setup-code.txt).

.PARAMETER InstallDir
    Where to install. Defaults to "$env:ProgramFiles\PrinterMonitor".

.PARAMETER BindAddr
    Address:port the web dashboard listens on. Defaults to 0.0.0.0:8000.

.PARAMETER AdminUsername
    Username for the first Manager account, created only if no .env/admin
    exists yet. Defaults to "admin".

.NOTES
    Run this from an elevated PowerShell ("Run as Administrator"), from the
    directory produced by `cargo build --release` -- i.e. with
    printer_monitor.exe, migrations\, and templates\ next to this script
    (or pass -SourceDir to point elsewhere).
#>
param(
    [string]$InstallDir = "$Env:ProgramFiles\PrinterMonitor",
    [string]$SourceDir = $PSScriptRoot,
    [string]$BindAddr = "0.0.0.0:8000",
    [string]$AdminUsername = "admin"
)

$ErrorActionPreference = "Stop"
$PollTaskName = "PrinterMonitorPoll"

function New-RandomBytes {
    param([int]$Count)
    $buf = New-Object byte[] $Count
    # Not the static Fill(): Windows PowerShell 5.1's .NET Framework lacks it.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buf)
    $rng.Dispose()
    return ,$buf
}

function New-RandomBase64Key {
    param([int]$Bytes = 32)
    return [Convert]::ToBase64String((New-RandomBytes -Count $Bytes))
}

function New-RandomPassword {
    param([int]$Length = 20)
    $random = New-RandomBytes -Count $Length
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) {
        [void]$sb.Append($chars[$random[$i] % $chars.Length])
    }
    return $sb.ToString()
}

$exeSource = Join-Path $SourceDir "printer_monitor.exe"
if (-not (Test-Path $exeSource)) {
    throw "Can't find printer_monitor.exe in '$SourceDir'. Build it first with 'cargo build --release' " +
          "and run this script from target\release\, or pass -SourceDir."
}

Write-Host "Installing Printer Monitor to $InstallDir ..."

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# This folder holds the encryption key, database and first password, and
# Program Files is readable by every user: limit it to SYSTEM + Administrators.
& icacls.exe $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $InstallDir (icacls exit code $LASTEXITCODE)." }
New-Item -ItemType Directory -Force -Path "$InstallDir\migrations\sqlite" | Out-Null
New-Item -ItemType Directory -Force -Path "$InstallDir\migrations\mysql" | Out-Null
New-Item -ItemType Directory -Force -Path "$InstallDir\templates" | Out-Null

# Stop and unregister an existing service first, so the .exe isn't locked
# while we overwrite it (an upgrade, not just a fresh install).
Get-ScheduledTask -TaskName $PollTaskName -ErrorAction SilentlyContinue | Stop-ScheduledTask
$existingService = Get-Service -Name "PrinterMonitor" -ErrorAction SilentlyContinue
if ($existingService) {
    Write-Host "Existing service found -- stopping it to update..." -ForegroundColor Yellow
    Stop-Service -Name "PrinterMonitor" -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    & "$InstallDir\printer_monitor.exe" service uninstall 2>$null | Out-Null
}

Copy-Item $exeSource "$InstallDir\printer_monitor.exe" -Force
Copy-Item "$SourceDir\migrations\sqlite\*.sql" "$InstallDir\migrations\sqlite\" -Force
Copy-Item "$SourceDir\migrations\mysql\*.sql" "$InstallDir\migrations\mysql\" -Force
Copy-Item "$SourceDir\templates\*" "$InstallDir\templates\" -Recurse -Force

$envPath = "$InstallDir\.env"
$envWritten = $false
$encryptionKey = $null
$sessionSecret = $null

if (Test-Path $envPath) {
    Write-Host ".env already exists at $envPath -- leaving it as-is (not regenerating secrets)." -ForegroundColor Yellow
} else {
    $encryptionKey = New-RandomBase64Key -Bytes 32
    $sessionSecret = New-RandomBase64Key -Bytes 32
    $dbPathForUrl = ($InstallDir -replace '\\', '/') + "/printer_monitor.db"
    @"
DATABASE_URL=sqlite:$dbPathForUrl
CREDENTIAL_ENCRYPTION_KEY=$encryptionKey
SESSION_SECRET=$sessionSecret
BIND_ADDR=$BindAddr
"@ | Set-Content -Path $envPath -Encoding utf8
    $envWritten = $true
}

Push-Location $InstallDir
try {
    & "$InstallDir\printer_monitor.exe" service install
    if ($LASTEXITCODE -ne 0) {
        throw "Service install failed (exit code $LASTEXITCODE). See $InstallDir\service.log if it exists."
    }

    # Give the first account a chance to exist before the service is the
    # only thing touching the database -- create-user is a no-op failure
    # (nonzero exit, caught below) if an account with this name is already
    # there, e.g. on a re-run of this script.
    $createdAdmin = $false
    $adminPassword = $null
    if (-not $existingService) {
        $adminPassword = New-RandomPassword -Length 20
        & "$InstallDir\printer_monitor.exe" create-user --username $AdminUsername --role manager --password $adminPassword 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $createdAdmin = $true
        }
    }

    Start-Service -Name "PrinterMonitor"

    # The service only serves the dashboard; this is what collects the data
    # (the Linux package uses a systemd timer for the same job).
    Register-ScheduledTask -TaskName $PollTaskName -Force `
        -Description "Polls printers for Printer Monitor every 5 minutes." `
        -Action (New-ScheduledTaskAction -Execute "$InstallDir\printer_monitor.exe" -Argument "poll" -WorkingDirectory $InstallDir) `
        -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)) `
        -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) `
        -Principal (New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount) | Out-Null
}
finally {
    Pop-Location
}

$portPart = ($BindAddr -split ':')[-1]
Write-Host ""
Write-Host "===================================================================" -ForegroundColor Green
Write-Host " Printer Monitor installed and running as a Windows service." -ForegroundColor Green
Write-Host " Dashboard: http://localhost:$portPart/" -ForegroundColor Green
Write-Host "===================================================================" -ForegroundColor Green

$setupCodeLines = New-Object System.Collections.Generic.List[string]
$setupCodeLines.Add("Printer Monitor -- setup code ($(Get-Date -Format s))")

if ($envWritten -or $createdAdmin) {
    Write-Host ""
    Write-Host "COPY THESE NOW -- they will not be shown again:" -ForegroundColor Cyan
    Write-Host ""
}

if ($envWritten) {
    Write-Host "  CREDENTIAL_ENCRYPTION_KEY = $encryptionKey"
    Write-Host "  SESSION_SECRET            = $sessionSecret"
    $setupCodeLines.Add("CREDENTIAL_ENCRYPTION_KEY=$encryptionKey")
    $setupCodeLines.Add("SESSION_SECRET=$sessionSecret")
} else {
    Write-Host ""
    Write-Host "  (.env already existed -- encryption/session keys were not regenerated.)" -ForegroundColor Yellow
}

if ($createdAdmin) {
    Write-Host ""
    Write-Host "  First login:"
    Write-Host "    Username: $AdminUsername"
    Write-Host "    Password: $adminPassword"
    $setupCodeLines.Add("ADMIN_USERNAME=$AdminUsername")
    $setupCodeLines.Add("ADMIN_PASSWORD=$adminPassword")
} elseif (-not $existingService) {
    Write-Host ""
    Write-Host "  (Could not create the first admin account automatically -- see" -ForegroundColor Yellow
    Write-Host "   $InstallDir\service.log, then create one yourself with:" -ForegroundColor Yellow
    Write-Host "     & '$InstallDir\printer_monitor.exe' create-user --username $AdminUsername --role manager" -ForegroundColor Yellow
}

if ($setupCodeLines.Count -gt 1) {
    $setupCodePath = "$InstallDir\setup-code.txt"
    ($setupCodeLines -join "`r`n") | Set-Content -Path $setupCodePath -Encoding utf8
    Write-Host ""
    Write-Host "These are also saved to: $setupCodePath (and the keys, to .env)"
}
Write-Host "===================================================================" -ForegroundColor Green
