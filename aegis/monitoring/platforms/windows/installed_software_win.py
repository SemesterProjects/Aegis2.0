"""Windows adapter for Scanner 12: Installed Software Scanner (read-only)."""

from __future__ import annotations

import base64
import json
import os
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.platforms.windows.startup_win import extract_executable_path
from aegis.monitoring.scanners.installed_software import (
    InstalledApp,
    InstalledSoftwareData,
)

logger = get_logger("windows.installed_software")


def _reg_str(key: Any, name: str) -> str:
    if winreg is None:
        return ""
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return str(val or "").strip()
    except OSError:
        return ""


def _batch_app_signatures(paths: list[str], warnings: list[str]) -> dict[str, tuple[str, str]]:
    if not paths:
        return {}
    encoded_paths = base64.b64encode(json.dumps(paths).encode("utf-8")).decode("ascii")
    script = f"""
$json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{encoded_paths}'))
$paths = $json | ConvertFrom-Json
$results = @(
    $paths | ForEach-Object {{
        $p = $_
        $status = 'UNAVAILABLE'
        $signer = ''
        try {{
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $status = $sig.Status.ToString()
            if ($sig.SignerCertificate) {{ $signer = [string]$sig.SignerCertificate.Subject }}
        }} catch {{}}
        [PSCustomObject]@{{ path = $p; status = $status; signer = $signer }}
    }}
)
@($results) | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        raw = run_powershell_json(
            script,
            operation="Installed software signature query",
            timeout=30.0,
        )
    except Exception as exc:
        logger.warning("Installed software signature lookup unavailable: %s", exc)
        warnings.append(f"Installed software signature lookup unavailable: {exc}")
        return {}

    if isinstance(raw, dict):
        raw = [raw]
    elif not isinstance(raw, list):
        return {}

    out: dict[str, tuple[str, str]] = {}
    for item in raw:
        if isinstance(item, dict) and item.get("path"):
            out[str(item["path"]).lower()] = (
                str(item.get("status") or "UNAVAILABLE"),
                str(item.get("signer") or ""),
            )
    return out


class WindowsInstalledSoftwareProvider:
    """Collects installed Windows software from Uninstall registry hives."""

    source_os = "windows"

    def __init__(self, include_signatures: bool = True) -> None:
        self.include_signatures = include_signatures

    def collect(self) -> InstalledSoftwareData:
        warnings: list[str] = []
        apps: list[InstalledApp] = []
        unique_exe_paths: dict[str, str] = {}

        if winreg is None:
            return InstalledSoftwareData(warnings=["winreg unavailable"])

        targets = [
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "x64",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                "x86",
            ),
            (
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "user",
            ),
        ]

        for hive, subkey, display_root, arch in targets:
            try:
                with winreg.OpenKey(hive, subkey) as root_key:
                    index = 0
                    while True:
                        try:
                            sub_name = winreg.EnumKey(root_key, index)
                            index += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(root_key, sub_name) as app_key:
                                display_name = _reg_str(app_key, "DisplayName")
                                if not display_name:
                                    continue
                                system_comp = _reg_str(app_key, "SystemComponent")
                                if system_comp == "1":
                                    continue

                                release_type = _reg_str(app_key, "ReleaseType")
                                parent_key = _reg_str(app_key, "ParentKeyName")
                                is_update = bool(
                                    release_type.lower() in ("update", "security update", "hotfix")
                                    or parent_key
                                )

                                install_loc = _reg_str(app_key, "InstallLocation")
                                uninstall_raw = _reg_str(app_key, "UninstallString")
                                display_icon = _reg_str(app_key, "DisplayIcon")

                                candidate_source = display_icon.split(",", 1)[0].strip() or uninstall_raw
                                exe_path = extract_executable_path(candidate_source)
                                exe_exists: bool | None = None
                                if exe_path and exe_path.lower().endswith(".exe"):
                                    exe_exists = os.path.isfile(exe_path)
                                    if exe_exists and len(unique_exe_paths) < 60:
                                        unique_exe_paths.setdefault(exe_path.lower(), exe_path)
                                elif install_loc:
                                    exe_exists = os.path.isdir(install_loc)

                                apps.append(
                                    InstalledApp(
                                        name=display_name,
                                        version=_reg_str(app_key, "DisplayVersion"),
                                        publisher=_reg_str(app_key, "Publisher"),
                                        install_location=install_loc,
                                        install_date=_reg_str(app_key, "InstallDate"),
                                        architecture=arch,
                                        registry_key=f"{display_root}\\{sub_name}",
                                        uninstall_string=redact_sensitive_arguments(uninstall_raw),
                                        executable_path=exe_path,
                                        executable_exists=exe_exists,
                                        is_update=is_update,
                                    )
                                )
                        except OSError:
                            continue
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                warnings.append(f"Access denied reading {display_root}: {exc}")
            except OSError as exc:
                warnings.append(f"Error reading {display_root}: {exc}")

        if self.include_signatures and unique_exe_paths:
            sig_map = _batch_app_signatures(list(unique_exe_paths.values()), warnings)
            for app in apps:
                if app.executable_path:
                    sig = sig_map.get(app.executable_path.lower())
                    if sig is not None:
                        app.signature_status, app.signer = sig

        missing_count = sum(1 for a in apps if a.executable_exists is False)
        unsigned_count = sum(
            1 for a in apps if a.signature_status not in ("Valid", "UNAVAILABLE")
        )
        return InstalledSoftwareData(
            applications=apps,
            total_applications=len(apps),
            missing_executables=missing_count,
            unsigned_applications=unsigned_count,
            warnings=warnings,
        )
