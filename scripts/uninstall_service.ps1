<#
.SYNOPSIS
    Stop and uninstall the AEGIS Endpoint Monitoring Windows Service.
.DESCRIPTION
    Must be run from an elevated (Administrator) PowerShell prompt.
    Does not delete collected SQLite evidence data unless -RemoveData is passed.
#>
param(
    [string]$DataDir = "C:\ProgramData\AEGIS",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Administrator privileges are required. Re-run PowerShell as Administrator."
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$serviceScript = Join-Path $repoRoot "aegis\monitoring\platforms\windows\windows_service.py"
$pythonExe = (Get-Command python).Source

$svc = Get-Service -Name AegisMonitorService -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    if ($svc.Status -ne "Stopped") {
        Write-Host "Stopping AegisMonitorService..."
        Stop-Service -Name AegisMonitorService -Force
    }
    & $pythonExe $serviceScript remove
    Write-Host "AegisMonitorService removed."
} else {
    Write-Host "AegisMonitorService is not currently installed."
}

if ($RemoveData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force $DataDir
    Write-Host "Removed data directory $DataDir"
}
