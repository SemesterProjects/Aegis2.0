"""Unit tests for Scanner 5: Startup and Persistence Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.platforms.windows.startup_win import extract_executable_path
from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.startup import (
    StartupData,
    StartupEntry,
    StartupScanner,
)


@dataclass
class FakeStartupProvider:
    data: StartupData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> StartupData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> StartupData:
    entries = [
        StartupEntry(
            name="SecurityHealth",
            command=r'"C:\Windows\System32\SecurityHealthSystray.exe" --token=secret123',
            executable_path=r"C:\Windows\System32\SecurityHealthSystray.exe",
            location=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            source="REGISTRY",
            scope="LOCAL_MACHINE",
            enabled=True,
            executable_exists=True,
            signature_status="Valid",
            publisher="CN=Microsoft Windows",
        ),
        StartupEntry(
            name="OrphanedUpdater",
            command=r"C:\ProgramData\RemovedApp\updater.exe --silent",
            executable_path=r"C:\ProgramData\RemovedApp\updater.exe",
            location=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            source="REGISTRY",
            scope="CURRENT_USER",
            enabled=True,
            executable_exists=False,
            signature_status="UNAVAILABLE",
            publisher="",
        ),
    ]
    return StartupData(
        entries=entries,
        total_entries=2,
        missing_executables=1,
        signed_executables=1,
        warnings=warnings or [],
    )


def test_extract_executable_path() -> None:
    assert (
        extract_executable_path(r'"C:\Program Files\App\app.exe" --minimized')
        == r"C:\Program Files\App\app.exe"
    )
    assert (
        extract_executable_path(r"C:\Windows\System32\cmd.exe /c echo hi")
        == r"C:\Windows\System32\cmd.exe"
    )
    assert extract_executable_path("") == ""


def test_startup_scanner_ok_redacts_and_tracks_missing() -> None:
    scanner = StartupScanner(FakeStartupProvider(data=_sample_data()))
    result = scanner.scan()

    assert result.scanner_name == "startup_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.data["total_entries"] == 2
    assert result.data["missing_executables"] == 1
    assert result.data["signed_executables"] == 1
    assert "secret123" not in result.data["entries"][0]["command"]
    assert "[REDACTED]" in result.data["entries"][0]["command"]
    assert result.data["entries"][1]["executable_exists"] is False

    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["status"] == "OK"


def test_startup_scanner_partial_with_warnings() -> None:
    provider = FakeStartupProvider(
        data=_sample_data(warnings=["Startup signature lookup unavailable"])
    )
    result = StartupScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"


def test_startup_scanner_permission_denied() -> None:
    provider = FakeStartupProvider(
        error=PermissionDeniedError("Startup registry query", "Access is denied")
    )
    result = StartupScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"


def test_startup_scanner_unavailable_on_error() -> None:
    provider = FakeStartupProvider(error=RuntimeError("Registry error"))
    result = StartupScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"
