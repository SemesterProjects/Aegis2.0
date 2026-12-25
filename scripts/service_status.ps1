<#
.SYNOPSIS
    Inspect AEGIS Windows Service status, health JSON, and recent log entries.
#>
param(
    [string]$DataDir = "C:\ProgramData\AEGIS",
    [int]$LogLines = 20
)

$ErrorActionPreference = "Continue"

Write-Host "=== Windows Service Status ==="
$svc = Get-Service -Name AegisMonitorService -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    $svc | Format-Table Name, DisplayName, Status, StartType -AutoSize
} else {
    Write-Host "AegisMonitorService is not installed."
}

Write-Host "=== Service Health ==="
$healthPath = Join-Path $DataDir "health.json"
if (Test-Path $healthPath) {
    Get-Content $healthPath
} else {
    Write-Host "No health file found at $healthPath"
}

Write-Host "=== Recent Log Lines ==="
$logPath = Join-Path $DataDir "logs\aegis_monitor.log"
if (Test-Path $logPath) {
    Get-Content $logPath -Tail $LogLines
} else {
    Write-Host "No log file found at $logPath"
}
