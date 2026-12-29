#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and unregisters the Printer Monitor Windows service.

.DESCRIPTION
    Does NOT delete the install directory, the database, or .env by
    default -- only the service registration -- so re-running
    install-windows.ps1 later picks the existing database and secrets back
    up. Pass -RemoveFiles to also delete the install directory entirely.
#>
param(
    [string]$InstallDir = "$Env:ProgramFiles\PrinterMonitor",
    [switch]$RemoveFiles
)

$ErrorActionPreference = "Stop"

Unregister-ScheduledTask -TaskName "PrinterMonitorPoll" -Confirm:$false -ErrorAction SilentlyContinue

$service = Get-Service -Name "PrinterMonitor" -ErrorAction SilentlyContinue
if ($service) {
    Write-Host "Stopping service..."
    Stop-Service -Name "PrinterMonitor" -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

$exe = Join-Path $InstallDir "printer_monitor.exe"
if (Test-Path $exe) {
    & $exe service uninstall
} else {
    Write-Host "printer_monitor.exe not found at $InstallDir -- service registration may already be gone." -ForegroundColor Yellow
}

if ($RemoveFiles) {
    Write-Host "Removing $InstallDir (including the database and .env -- this cannot be undone)..." -ForegroundColor Yellow
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
} else {
    Write-Host "Service removed. Files, database, and .env left in place at $InstallDir." -ForegroundColor Green
    Write-Host "Re-run install-windows.ps1 to reinstall using the same data; pass -RemoveFiles here to delete everything instead."
}
