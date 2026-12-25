"""Unit tests for Scanner 1: System Information Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.system_info import (
    BootInfo,
    CPUInfo,
    DiskInfo,
    RAMInfo,
    SystemInfoData,
    SystemInfoScanner,
    format_uptime,
)


@dataclass
class FakeSystemInfoProvider:
    data: SystemInfoData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> SystemInfoData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> SystemInfoData:
    return SystemInfoData(
        hostname="AEGIS-TEST-PC",
        os_name="Windows",
        os_edition="Microsoft Windows 11 Pro",
        os_version="10.0.26100",
        os_build="26100",
        os_architecture="64-bit",
        domain_or_workgroup="WORKGROUP",
        timezone_name="IST",
        cpu=CPUInfo(
            model="Intel(R) Core(TM) i7",
            architecture="AMD64",
            physical_cores=8,
            logical_cores=16,
            current_mhz=2800.0,
            max_mhz=3600.0,
        ),
        ram=RAMInfo(
            total_bytes=16 * 1024**3,
            available_bytes=8 * 1024**3,
            used_bytes=8 * 1024**3,
            percent_used=50.0,
        ),
        disks=[
            DiskInfo(
                device="C:\\",
                mountpoint="C:\\",
                filesystem="NTFS",
                total_bytes=512 * 1024**3,
                used_bytes=200 * 1024**3,
                free_bytes=312 * 1024**3,
                percent_used=39.1,
            )
        ],
        boot=BootInfo(
            boot_time_utc="2026-12-24T10:00:00Z",
            uptime_seconds=90061,
            uptime_human=format_uptime(90061),
            firmware_type="UEFI",
            secure_boot_enabled=True,
        ),
        warnings=warnings or [],
    )


def test_format_uptime() -> None:
    assert format_uptime(0) == "0s"
    assert format_uptime(65) == "1m 5s"
    assert format_uptime(3661) == "1h 1m 1s"
    assert format_uptime(90061) == "1d 1h 1m 1s"


def test_system_info_scanner_ok_and_json_serializable() -> None:
    scanner = SystemInfoScanner(FakeSystemInfoProvider(data=_sample_data()))
    result = scanner.scan()

    assert result.scanner_name == "system_info_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.error is None
    assert result.reason_code is None
    assert result.duration_ms >= 0
    assert result.data["hostname"] == "AEGIS-TEST-PC"
    assert result.data["cpu"]["logical_cores"] == 16
    assert result.data["ram"]["percent_used"] == 50.0
    assert len(result.data["disks"]) == 1
    assert result.data["boot"]["secure_boot_enabled"] is True

    # Ensure output is cleanly JSON-serializable for UEM & SQLite later
    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["status"] == "OK"
    assert "warnings" not in decoded["data"]


def test_system_info_scanner_partial_when_warnings_present() -> None:
    provider = FakeSystemInfoProvider(
        data=_sample_data(warnings=["Secure Boot status unavailable: access denied"])
    )
    result = SystemInfoScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"
    assert len(result.warnings) == 1


def test_system_info_scanner_permission_denied() -> None:
    provider = FakeSystemInfoProvider(
        error=PermissionDeniedError("System query", "Access is denied")
    )
    result = SystemInfoScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"
    assert "Access is denied" in (result.error or "")
    assert result.data == {}


def test_system_info_scanner_unavailable_on_unexpected_error() -> None:
    provider = FakeSystemInfoProvider(error=RuntimeError("WMI service stopped"))
    result = SystemInfoScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"
    assert "WMI service stopped" in (result.error or "")
    assert result.data == {}
