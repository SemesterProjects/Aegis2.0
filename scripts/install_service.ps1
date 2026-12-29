<#
.SYNOPSIS
    Install and configure the AEGIS Endpoint Monitoring Windows Service.
.DESCRIPTION
    Must be run from an elevated (Administrator) PowerShell prompt.
    Configures automatic startup and Windows Service Recovery (restart on failure).
#>
param(
    [string]$DataDir = "C:\ProgramData\AEGIS",
    [switch]$StartNow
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

python -c "import win32serviceutil, servicemanager" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "pywin32 is not installed. Run: python -m pip install pywin32"
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "logs") | Out-Null

$configPath = Join-Path $DataDir "service_config.json"
if (-not (Test-Path $configPath)) {
    @{
        db_path = (Join-Path $DataDir "aegis_monitoring.db")
        lock_path = (Join-Path $DataDir "aegis_monitoring.lock")
        health_file = (Join-Path $DataDir "health.json")
        log_file = (Join-Path $DataDir "logs\aegis_monitor.log")
        fast_mode = $true
        fast_interval_seconds = 30.0
        slow_interval_seconds = 300.0
        retention_max_runs = 50
    } | ConvertTo-Json -Depth 4 | Set-Content -Path $configPath -Encoding UTF8
    Write-Host "Created default config at $configPath"
}

[Environment]::SetEnvironmentVariable("AEGIS_DATA_DIR", $DataDir, "Machine")

Write-Host "Installing AegisMonitorService using $pythonExe ..."
& $pythonExe $serviceScript --startup auto install
if ($LASTEXITCODE -ne 0) {
    throw "Service installation failed (exit code $LASTEXITCODE)."
}

# Configure Windows Service Recovery: restart after 10s, 30s, 60s; reset counter after 24h.
sc.exe failure AegisMonitorService reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
sc.exe failureflag AegisMonitorService 1 | Out-Null

Write-Host "AegisMonitorService installed with AUTO startup and crash recovery."
if ($StartNow) {
    Start-Service -Name AegisMonitorService
    Get-Service -Name AegisMonitorService | Format-Table Name, Status, StartType -AutoSize
}
