"""Windows adapter for Scanner 5: Startup and Persistence Scanner.

Collects:
- HKCU / HKLM / WOW6432Node Run and RunOnce registry entries via `winreg`.
- Startup approval states (`StartupApproved\\Run` and `StartupApproved\\StartupFolder`).
- Current-user and All-Users Startup folder items.
- Executable path resolution, missing-binary detection, and Authenticode signatures.
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.startup import StartupData, StartupEntry

logger = get_logger("windows.startup")

_QUOTED_PATH_RE = re.compile(r'^\s*"([^"]+)"')
_EXE_EXT_RE = re.compile(r'^(.+?\.(?:exe|com|bat|cmd|ps1|vbs|msc|dll))(?:\s|$)', re.IGNORECASE)


def extract_executable_path(command: str) -> str:
    """Extract and expand the executable path from a Windows startup command line."""
    raw = (command or "").strip()
    if not raw:
        return ""
    match = _QUOTED_PATH_RE.match(raw)
    if match:
        candidate = match.group(1)
    else:
        ext_match = _EXE_EXT_RE.match(raw)
        if ext_match:
            candidate = ext_match.group(1)
        else:
            candidate = raw.split()[0]
    return os.path.normpath(os.path.expandvars(candidate.strip()))


def _read_approval_map(hive: int, subkey: str) -> dict[str, bool]:
    """Read Windows StartupApproved binary flags (first byte: even/02/06=enabled, 03=disabled)."""
    if winreg is None:
        return {}
    approvals: dict[str, bool] = {}
    try:
        with winreg.OpenKey(hive, subkey) as key:
            index = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, index)
                    index += 1
                    if isinstance(value, (bytes, bytearray)) and len(value) >= 1:
                        # Windows stores 0x02/0x06 for enabled, 0x03/0x01 for disabled.
                        approvals[name.lower()] = (value[0] % 2 == 0)
                except OSError:
                    break
    except OSError:
        pass
    return approvals


def _batch_signatures(paths: list[str], warnings: list[str]) -> dict[str, tuple[str, str]]:
    """Query Authenticode signatures for unique startup binaries in one PowerShell call."""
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
        $publisher = ''
        try {{
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $status = $sig.Status.ToString()
            if ($sig.SignerCertificate) {{ $publisher = [string]$sig.SignerCertificate.Subject }}
        }} catch {{}}
        [PSCustomObject]@{{
            path      = $p
            status    = $status
            publisher = $publisher
        }}
    }}
)
@($results) | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        raw = run_powershell_json(
            script,
            operation="Windows startup signature query",
            timeout=25.0,
        )
    except Exception as exc:
        logger.warning("Startup signature lookup unavailable: %s", exc)
        warnings.append(f"Startup signature lookup unavailable: {exc}")
        return {}

    if isinstance(raw, dict):
        raw = [raw]
    elif not isinstance(raw, list):
        return {}

    out: dict[str, tuple[str, str]] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "")
        if p:
            out[p.lower()] = (
                str(item.get("status") or "UNAVAILABLE"),
                str(item.get("publisher") or ""),
            )
    return out


class WindowsStartupProvider:
    """Collects Windows startup applications and registry Run/RunOnce persistence."""

    source_os = "windows"

    def __init__(self, include_signatures: bool = True) -> None:
        self.include_signatures = include_signatures

    def collect(self) -> StartupData:
        warnings: list[str] = []
        entries: list[StartupEntry] = []

        if winreg is not None:
            entries.extend(self._collect_registry_runs(warnings))

        entries.extend(self._collect_startup_folders(warnings))

        unique_paths: dict[str, str] = {}
        for entry in entries:
            if entry.executable_path and entry.executable_exists:
                key = entry.executable_path.lower()
                if key not in unique_paths and entry.executable_path.lower().endswith(
                    (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".msc")
                ):
                    unique_paths[key] = entry.executable_path

        if self.include_signatures and unique_paths:
            sig_map = _batch_signatures(list(unique_paths.values()), warnings)
            for entry in entries:
                if entry.executable_path:
                    sig = sig_map.get(entry.executable_path.lower())
                    if sig is not None:
                        entry.signature_status, entry.publisher = sig

        missing_count = sum(1 for e in entries if e.executable_exists is False)
        signed_count = sum(1 for e in entries if e.signature_status == "Valid")

        return StartupData(
            entries=entries,
            total_entries=len(entries),
            missing_executables=missing_count,
            signed_executables=signed_count,
            warnings=warnings,
        )

    def _collect_registry_runs(self, warnings: list[str]) -> list[StartupEntry]:
        assert winreg is not None
        hkcu_approvals = _read_approval_map(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )
        hklm_approvals = _read_approval_map(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )
        hklm32_approvals = _read_approval_map(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        )

        targets: list[tuple[int, str, str, str, dict[str, bool]]] = [
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "CURRENT_USER",
                hkcu_approvals,
            ),
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "CURRENT_USER",
                hkcu_approvals,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                "LOCAL_MACHINE",
                hklm_approvals,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "LOCAL_MACHINE",
                hklm_approvals,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "LOCAL_MACHINE",
                hklm32_approvals,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                "LOCAL_MACHINE",
                hklm32_approvals,
            ),
        ]

        results: list[StartupEntry] = []
        for hive, subkey, display_loc, scope, approvals in targets:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                            index += 1
                        except OSError:
                            break
                        cmd = redact_sensitive_arguments(str(value or ""))
                        exe_path = extract_executable_path(str(value or ""))
                        exists: bool | None = os.path.isfile(exe_path) if exe_path else None
                        results.append(
                            StartupEntry(
                                name=str(name),
                                command=cmd,
                                executable_path=exe_path,
                                location=display_loc,
                                source="REGISTRY",
                                scope=scope,
                                enabled=approvals.get(str(name).lower()),
                                executable_exists=exists,
                            )
                        )
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                warnings.append(f"Access denied reading {display_loc}: {exc}")
            except OSError:
                continue
        return results

    def _collect_startup_folders(self, warnings: list[str]) -> list[StartupEntry]:
        folder_approvals: dict[str, bool] = {}
        if winreg is not None:
            folder_approvals.update(
                _read_approval_map(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                )
            )
            folder_approvals.update(
                _read_approval_map(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                )
            )

        folders: list[tuple[str, str]] = []
        appdata = os.environ.get("APPDATA")
        if appdata:
            folders.append(
                (
                    os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
                    "CURRENT_USER",
                )
            )
        programdata = os.environ.get("PROGRAMDATA")
        if programdata:
            folders.append(
                (
                    os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
                    "ALL_USERS",
                )
            )

        results: list[StartupEntry] = []
        for folder, scope in folders:
            if not os.path.isdir(folder):
                continue
            try:
                for item in os.listdir(folder):
                    if item.lower() == "desktop.ini":
                        continue
                    full_path = os.path.join(folder, item)
                    if not os.path.isfile(full_path):
                        continue
                    results.append(
                        StartupEntry(
                            name=item,
                            command=full_path,
                            executable_path=full_path,
                            location=folder,
                            source="STARTUP_FOLDER",
                            scope=scope,
                            enabled=folder_approvals.get(item.lower()),
                            executable_exists=True,
                        )
                    )
            except PermissionError as exc:
                warnings.append(f"Access denied reading startup folder {folder}: {exc}")
            except OSError as exc:
                warnings.append(f"Error reading startup folder {folder}: {exc}")
        return results
