"""Windows adapter for Scanner 8: Security Configuration Scanner.

Read-only collection of Defender, Security Center, UAC, Secure Boot, BitLocker,
Windows Update, SmartScreen, and security services. Clearly distinguishes
disabled protection from unavailable or permission-denied queries.
"""

from __future__ import annotations

from typing import Any

import psutil

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.security_config import (
    BitLockerVolume,
    DefenderConfig,
    SecurityConfigData,
    SecurityServiceStatus,
    SmartScreenConfig,
    UACConfig,
    WindowsUpdateConfig,
)

logger = get_logger("windows.security_config")

_SECURITY_SERVICES = ("WinDefend", "wscsvc", "mpssvc", "wuauserv", "BDESVC")

_WINDOWS_SECURITY_SCRIPT = r"""
$defender = [PSCustomObject]@{
    status = 'UNAVAILABLE'; realtime_protection = $null; tamper_protection = $null
    sig_version = ''; sig_updated = ''; reason_code = 'COLLECTION_UNAVAILABLE'
}
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $rt = [bool]$mp.RealTimeProtectionEnabled
    $tp = $null
    if ($null -ne $mp.IsTamperProtected) { $tp = [bool]$mp.IsTamperProtected }
    $sigVer = [string]$mp.AntivirusSignatureVersion
    $sigDate = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { '' }
    $defender = [PSCustomObject]@{
        status = if ($rt) { 'OK' } else { 'DISABLED' }
        realtime_protection = $rt
        tamper_protection = $tp
        sig_version = $sigVer
        sig_updated = $sigDate
        reason_code = if ($rt) { '' } else { 'PROTECTION_DISABLED' }
    }
} catch {
    $msg = $_.Exception.Message.ToLower()
    if ($msg -match 'access|permission|authorized') {
        $defender.status = 'PERMISSION_DENIED'
        $defender.reason_code = 'PERMISSION_DENIED'
    }
}

$scStatus = 'UNAVAILABLE'
$avProducts = @()
try {
    $av = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
    $scStatus = 'OK'
    $avProducts = @($av | ForEach-Object { [string]$_.displayName })
} catch {}

$bitlocker = @()
try {
    $vols = @(Get-BitLockerVolume -ErrorAction Stop)
    $bitlocker = @($vols | ForEach-Object {
        [PSCustomObject]@{
            mount_point = [string]$_.MountPoint
            protection_status = [string]$_.ProtectionStatus
            encryption_percentage = [double]$_.EncryptionPercentage
            status = 'OK'
        }
    })
} catch {
    $msg = $_.Exception.Message.ToLower()
    $st = if ($msg -match 'access|permission|privilege|elevation') { 'PERMISSION_DENIED' } else { 'UNAVAILABLE' }
    $bitlocker = @([PSCustomObject]@{
        mount_point = ''; protection_status = 'UNKNOWN'; encryption_percentage = $null; status = $st
    })
}

$lastUpdate = ''
try {
    $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hf -and $hf.InstalledOn) { $lastUpdate = $hf.InstalledOn.ToUniversalTime().ToString('o') }
} catch {}

[PSCustomObject]@{
    defender            = $defender
    security_center     = $scStatus
    registered_av       = $avProducts
    bitlocker           = $bitlocker
    last_installed_date = $lastUpdate
} | ConvertTo-Json -Depth 6 -Compress
"""


def _reg_val(hive: int, subkey: str, name: str) -> Any | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(hive, subkey) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except OSError:
        return None


def _key_exists(hive: int, subkey: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(hive, subkey):
            return True
    except OSError:
        return False


class WindowsSecurityConfigProvider:
    """Collects Windows endpoint security configuration without modifying settings."""

    source_os = "windows"

    def collect(self) -> SecurityConfigData:
        warnings: list[str] = []

        # 1. Security services via psutil
        services: list[SecurityServiceStatus] = []
        service_map: dict[str, str] = {}
        if hasattr(psutil, "win_service_get"):
            for svc_name in _SECURITY_SERVICES:
                try:
                    info = psutil.win_service_get(svc_name).as_dict()
                    st = str(info.get("status") or "UNAVAILABLE")
                    services.append(
                        SecurityServiceStatus(
                            name=svc_name,
                            status=st,
                            start_type=str(info.get("start_type") or ""),
                        )
                    )
                    service_map[svc_name] = st
                except Exception:
                    services.append(SecurityServiceStatus(name=svc_name, status="UNAVAILABLE"))
                    service_map[svc_name] = "UNAVAILABLE"

        # 2. UAC, Secure Boot, SmartScreen, Pending Reboot via winreg
        uac = UACConfig()
        secure_boot: bool | None = None
        smartscreen = SmartScreenConfig()
        pending_reboot: bool | None = None

        if winreg is not None:
            pol_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            enable_lua = _reg_val(winreg.HKEY_LOCAL_MACHINE, pol_key, "EnableLUA")
            consent = _reg_val(winreg.HKEY_LOCAL_MACHINE, pol_key, "ConsentPromptBehaviorAdmin")
            secure_desk = _reg_val(winreg.HKEY_LOCAL_MACHINE, pol_key, "PromptOnSecureDesktop")
            if enable_lua is not None or consent is not None:
                enabled_bool = bool(enable_lua) if enable_lua is not None else True
                if not enabled_bool:
                    level = "DISABLED"
                elif consent is not None and int(consent) >= 2 and int(secure_desk or 0) == 1:
                    level = "ALWAYS_NOTIFY"
                elif consent is not None and int(consent) >= 2:
                    level = "NOTIFY_ON_APP_CHANGES"
                elif consent is not None and int(consent) == 1:
                    level = "NOTIFY_ON_APP_CHANGES_WITHOUT_DIM"
                else:
                    level = "NEVER_NOTIFY"
                uac = UACConfig(
                    status="OK" if enabled_bool else "DISABLED",
                    enabled=enabled_bool,
                    level=level,
                )

            sb = _reg_val(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "UEFISecureBootEnabled",
            )
            if sb is not None:
                secure_boot = bool(sb)

            ss_val = _reg_val(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
                "SmartScreenEnabled",
            )
            if ss_val is not None:
                ss_str = str(ss_val)
                smartscreen = SmartScreenConfig(
                    status="DISABLED" if ss_str.lower() == "off" else "OK",
                    level=ss_str,
                )

            pending_reboot = _key_exists(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            )

        # 3. Defender, Security Center, BitLocker, Windows Update via PowerShell
        defender = DefenderConfig(service_status=service_map.get("WinDefend", ""))
        sc_status = "UNAVAILABLE"
        registered_av: list[str] = []
        bitlocker_volumes: list[BitLockerVolume] = []
        win_update = WindowsUpdateConfig(
            status="OK" if service_map.get("wuauserv") else "UNAVAILABLE",
            service_status=service_map.get("wuauserv", ""),
            pending_reboot=pending_reboot,
        )

        try:
            raw = run_powershell_json(
                _WINDOWS_SECURITY_SCRIPT,
                operation="Windows security configuration query",
                timeout=30.0,
            )
            if isinstance(raw, dict):
                d_raw = raw.get("defender") or {}
                defender = DefenderConfig(
                    status=str(d_raw.get("status") or "UNAVAILABLE"),
                    service_status=service_map.get("WinDefend", ""),
                    realtime_protection=d_raw.get("realtime_protection"),
                    tamper_protection=d_raw.get("tamper_protection"),
                    antivirus_signature_version=str(d_raw.get("sig_version") or ""),
                    antivirus_signature_last_updated=str(d_raw.get("sig_updated") or ""),
                    reason_code=str(d_raw.get("reason_code") or ""),
                )
                if defender.status in ("UNAVAILABLE", "PERMISSION_DENIED"):
                    warnings.append(f"Microsoft Defender status: {defender.status}")

                sc_status = str(raw.get("security_center") or "UNAVAILABLE")
                registered_av = [str(x) for x in (raw.get("registered_av") or []) if x]

                for b in raw.get("bitlocker") or []:
                    if not isinstance(b, dict):
                        continue
                    vol = BitLockerVolume(
                        mount_point=str(b.get("mount_point") or ""),
                        protection_status=str(b.get("protection_status") or "UNKNOWN"),
                        encryption_percentage=b.get("encryption_percentage"),
                        status=str(b.get("status") or "UNAVAILABLE"),
                    )
                    bitlocker_volumes.append(vol)
                    if vol.status in ("UNAVAILABLE", "PERMISSION_DENIED"):
                        warnings.append(f"BitLocker status: {vol.status}")

                last_date = str(raw.get("last_installed_date") or "")
                if last_date:
                    win_update.last_installed_date = last_date
        except Exception as exc:
            logger.warning("Security config PowerShell query unavailable: %s", exc)
            warnings.append(f"Security config query unavailable: {exc}")

        return SecurityConfigData(
            defender=defender,
            security_center_status=sc_status,
            registered_antivirus=registered_av,
            uac=uac,
            secure_boot_enabled=secure_boot,
            bitlocker_volumes=bitlocker_volumes,
            windows_update=win_update,
            smartscreen=smartscreen,
            security_services=services,
            warnings=warnings,
        )
