"""Unit tests for Scanner 4: Windows Services Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.services import (
    ServiceInfo,
    ServicesData,
    ServicesScanner,
)


@dataclass
class FakeServiceProvider:
    data: ServicesData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> ServicesData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> ServicesData:
    services = [
        ServiceInfo(
            name="WinDefend",
            display_name="Microsoft Defender Antivirus Service",
            description="Helps protect users from malware.",
            status="running",
            start_type="automatic",
            executable_path=r'"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"',
            service_account="LocalSystem",
            pid=3100,
        ),
        ServiceInfo(
            name="Spooler",
            display_name="Print Spooler",
            description="Loads files to memory for later printing.",
            status="stopped",
            start_type="manual",
            executable_path=r"C:\WINDOWS\System32\spoolsv.exe",
            service_account="LocalSystem",
            pid=None,
        ),
    ]
    return ServicesData(
        services=services,
        total_services=2,
        running_services=1,
        stopped_services=1,
        warnings=warnings or [],
    )


def test_services_scanner_ok_and_json_serializable() -> None:
    scanner = ServicesScanner(FakeServiceProvider(data=_sample_data()))
    result = scanner.scan()

    assert result.scanner_name == "services_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.data["total_services"] == 2
    assert result.data["running_services"] == 1
    assert result.data["stopped_services"] == 1
    assert result.data["services"][0]["pid"] == 3100
    assert result.data["services"][1]["pid"] is None

    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["status"] == "OK"


def test_services_scanner_partial_with_warnings() -> None:
    provider = FakeServiceProvider(
        data=_sample_data(warnings=["Detailed configuration denied for 2 protected service(s)"])
    )
    result = ServicesScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"
    assert len(result.warnings) == 1


def test_services_scanner_permission_denied() -> None:
    provider = FakeServiceProvider(
        error=PermissionDeniedError("Service Control Manager", "Access is denied")
    )
    result = ServicesScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"


def test_services_scanner_unavailable_on_error() -> None:
    provider = FakeServiceProvider(error=RuntimeError("SCM unavailable"))
    result = ServicesScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"


def test_services_scanner_redacts_executable_path_secrets() -> None:
    data = ServicesData(
        services=[
            ServiceInfo(
                name="CustomSvc",
                status="running",
                executable_path=r'"C:\App\svc.exe" --api-key=supersecret123',
            )
        ],
        total_services=1,
        running_services=1,
        stopped_services=0,
    )
    result = ServicesScanner(FakeServiceProvider(data=data)).scan()
    exe_path = result.data["services"][0]["executable_path"]
    assert "supersecret123" not in exe_path
    assert "[REDACTED]" in exe_path
