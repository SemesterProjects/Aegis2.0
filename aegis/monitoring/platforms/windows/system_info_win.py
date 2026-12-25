"""Windows adapter for Scanner 1: System Information Scanner.

Uses:
1. `psutil` for fast cross-platform metrics (CPU, RAM, disks, uptime, boot time).
2. `winreg` (stdlib) for instant Windows metadata (edition, build, CPU brand name,
   and UEFI Secure Boot state).
3. A read-only PowerShell/CIM call only for domain/workgroup and Secure Boot
   fallback if the registry key is unavailable.
"""

from __future__ import annotations

import platform
import socket
import time
from datetime import datetime, timezone
from typing import Any

import psutil

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.system_info import (
    BootInfo,
    CPUInfo,
    DiskInfo,
    RAMInfo,
    SystemInfoData,
    format_uptime,
)
from aegis.scanner.scanner import PermissionDeniedError

logger = get_logger("windows.system_info")

_WINDOWS_METADATA_SCRIPT = r"""
$cs = Get-CimInstance Win32_ComputerSystem
$secureBoot = $null
$secureBootError = $null
try {
    $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
} catch {
    $secureBootError = $_.Exception.Message
}
$domain = if ($cs.PartOfDomain) { $cs.Domain } else { $cs.Workgroup }
[PSCustomObject]@{
    domain            = $domain
    secure_boot       = $secureBoot
    secure_boot_error = $secureBootError
} | ConvertTo-Json -Depth 4 -Compress
"""


def _read_registry_value(hive: int, subkey: str, value_name: str) -> Any | None:
    """Safely read a single Windows registry value, returning None if missing."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(hive, subkey) as key:
            value, _ = winreg.QueryValueEx(key, value_name)
            return value
    except OSError:
        return None


class WindowsSystemInfoProvider:
    """Collects Windows system information using psutil, winreg, and PowerShell/CIM."""

    source_os = "windows"

    def collect(self) -> SystemInfoData:
        warnings: list[str] = []

        # 1. Basic OS / host metadata (no admin rights needed)
        hostname = socket.gethostname()
        uname = platform.uname()
        timezone_name = (
            time.tzname[time.daylight]
            if time.daylight and len(time.tzname) > 1
            else time.tzname[0]
        )

        # 2. Boot time and uptime
        boot_epoch = psutil.boot_time()
        boot_dt = datetime.fromtimestamp(boot_epoch, tz=timezone.utc)
        uptime_seconds = max(0, int(time.time() - boot_epoch))
        boot = BootInfo(
            boot_time_utc=boot_dt.isoformat().replace("+00:00", "Z"),
            uptime_seconds=uptime_seconds,
            uptime_human=format_uptime(uptime_seconds),
        )

        # 3. CPU info via psutil
        freq = psutil.cpu_freq()
        cpu = CPUInfo(
            model=uname.processor or "",
            architecture=uname.machine or "",
            physical_cores=psutil.cpu_count(logical=False),
            logical_cores=psutil.cpu_count(logical=True),
            current_mhz=round(freq.current, 1) if freq and freq.current else None,
            max_mhz=round(freq.max, 1) if freq and freq.max else None,
        )

        # 4. RAM info via psutil
        vm = psutil.virtual_memory()
        ram = RAMInfo(
            total_bytes=int(vm.total),
            available_bytes=int(vm.available),
            used_bytes=int(vm.used),
            percent_used=float(vm.percent),
        )

        # 5. Fixed local disks (skip inaccessible/unready drives gracefully)
        disks: list[DiskInfo] = []
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in (part.opts or "").lower() or not part.fstype:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError) as exc:
                warnings.append(f"Disk {part.device} unavailable: {exc}")
                continue
            disks.append(
                DiskInfo(
                    device=part.device,
                    mountpoint=part.mountpoint,
                    filesystem=part.fstype,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    percent_used=float(usage.percent),
                )
            )

        # 6. Fast Windows registry metadata (edition, build, CPU model, UEFI state)
        os_edition = uname.version or platform.platform()
        os_version = uname.version or ""
        os_build = ""
        os_architecture = uname.machine or ""
        domain_or_workgroup = ""

        if winreg is not None:
            nt_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            product_name = _read_registry_value(winreg.HKEY_LOCAL_MACHINE, nt_key, "ProductName")
            display_ver = _read_registry_value(winreg.HKEY_LOCAL_MACHINE, nt_key, "DisplayVersion")
            current_build = _read_registry_value(winreg.HKEY_LOCAL_MACHINE, nt_key, "CurrentBuild")
            ubr = _read_registry_value(winreg.HKEY_LOCAL_MACHINE, nt_key, "UBR")
            if product_name:
                os_edition = f"{product_name} ({display_ver})" if display_ver else str(product_name)
            if current_build:
                os_build = f"{current_build}.{ubr}" if ubr is not None else str(current_build)

            cpu_name = _read_registry_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                "ProcessorNameString",
            )
            if isinstance(cpu_name, str) and cpu_name.strip():
                cpu.model = " ".join(cpu_name.split())

            sb_state = _read_registry_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "UEFISecureBootEnabled",
            )
            if sb_state is not None:
                boot.firmware_type = "UEFI"
                boot.secure_boot_enabled = bool(sb_state)

        # 7. Supplementary PowerShell/CIM query for domain/workgroup & Secure Boot fallback
        cim_data = self._collect_windows_metadata(warnings)
        if cim_data:
            domain_or_workgroup = str(cim_data.get("domain") or "").strip()
            if boot.secure_boot_enabled is None:
                secure_boot = cim_data.get("secure_boot")
                if isinstance(secure_boot, bool):
                    boot.secure_boot_enabled = secure_boot
                else:
                    sb_err = cim_data.get("secure_boot_error")
                    warnings.append(
                        f"Secure Boot status unavailable: {sb_err}"
                        if sb_err
                        else "Secure Boot status unavailable"
                    )

        return SystemInfoData(
            hostname=hostname,
            os_name=uname.system or "Windows",
            os_edition=os_edition,
            os_version=os_version,
            os_build=os_build,
            os_architecture=os_architecture,
            domain_or_workgroup=domain_or_workgroup,
            timezone_name=timezone_name,
            cpu=cpu,
            ram=ram,
            disks=disks,
            boot=boot,
            warnings=warnings,
        )

    def _collect_windows_metadata(self, warnings: list[str]) -> dict[str, Any] | None:
        try:
            result = run_powershell_json(
                _WINDOWS_METADATA_SCRIPT,
                operation="Windows system metadata query",
                timeout=30.0,
            )
            return result if isinstance(result, dict) else None
        except PermissionDeniedError as exc:
            logger.warning("Elevated metadata denied: %s", exc)
            warnings.append(f"Windows CIM metadata permission denied: {exc}")
            return None
        except Exception as exc:
            logger.warning("Windows CIM metadata unavailable: %s", exc)
            warnings.append(f"Windows CIM metadata unavailable: {exc}")
            return None
