"""Unit tests for Scanner 12: Installed Software Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.installed_software import (
    InstalledApp,
    InstalledSoftwareData,
    InstalledSoftwareScanner,
)


@dataclass
class FakeSoftwareProvider:
    data: InstalledSoftwareData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> InstalledSoftwareData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def test_installed_software_ok_redacts_and_tracks_missing() -> None:
    data = InstalledSoftwareData(
        applications=[
            InstalledApp(
                name="SampleApp",
                version="1.2.3",
                publisher="Example Inc",
                architecture="x64",
                uninstall_string=r'"C:\App\uninstall.exe" --token=mysecret',
                executable_exists=False,
                signature_status="NotSigned",
            )
        ],
        total_applications=1,
        missing_executables=1,
        unsigned_applications=1,
    )
    res = InstalledSoftwareScanner(FakeSoftwareProvider(data=data)).scan()
    assert res.status == ScanStatus.OK
    assert res.data["missing_executables"] == 1
    assert res.data["unsigned_applications"] == 1
    assert "mysecret" not in res.data["applications"][0]["uninstall_string"]
    assert "[REDACTED]" in res.data["applications"][0]["uninstall_string"]
    assert json.loads(json.dumps(res.to_dict()))["status"] == "OK"


def test_installed_software_empty_partial_and_errors() -> None:
    assert InstalledSoftwareScanner(FakeSoftwareProvider(data=InstalledSoftwareData())).scan().status == ScanStatus.OK
    assert (
        InstalledSoftwareScanner(
            FakeSoftwareProvider(data=InstalledSoftwareData(warnings=["HKLM denied"]))
        ).scan().status
        == ScanStatus.PARTIAL
    )
    assert (
        InstalledSoftwareScanner(
            FakeSoftwareProvider(error=PermissionDeniedError("Uninstall", "Access is denied"))
        ).scan().status
        == ScanStatus.PERMISSION_DENIED
    )
    assert (
        InstalledSoftwareScanner(FakeSoftwareProvider(error=RuntimeError("Registry failure"))).scan().status
        == ScanStatus.UNAVAILABLE
    )
