"""Unit tests for Scanner 8: Security Configuration Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.security_config import (
    BitLockerVolume,
    DefenderConfig,
    SecurityConfigData,
    SecurityConfigScanner,
    SmartScreenConfig,
    UACConfig,
    WindowsUpdateConfig,
)


@dataclass
class FakeSecurityProvider:
    data: SecurityConfigData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> SecurityConfigData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def test_security_config_distinguishes_disabled_vs_unavailable() -> None:
    data = SecurityConfigData(
        defender=DefenderConfig(
            status="DISABLED",
            service_status="running",
            realtime_protection=False,
            reason_code="PROTECTION_DISABLED",
        ),
        security_center_status="OK",
        uac=UACConfig(status="OK", enabled=True, level="ALWAYS_NOTIFY"),
        secure_boot_enabled=True,
        bitlocker_volumes=[BitLockerVolume(mount_point="C:", status="PERMISSION_DENIED")],
        windows_update=WindowsUpdateConfig(status="OK", pending_reboot=False),
        smartscreen=SmartScreenConfig(status="OK", level="Warn"),
        warnings=["BitLocker status: PERMISSION_DENIED"],
    )
    res = SecurityConfigScanner(FakeSecurityProvider(data=data)).scan()
    assert res.status == ScanStatus.PARTIAL
    assert res.data["defender"]["status"] == "DISABLED"
    assert res.data["bitlocker_volumes"][0]["status"] == "PERMISSION_DENIED"
    assert json.loads(json.dumps(res.to_dict()))["status"] == "PARTIAL"


def test_security_config_ok_permission_denied_and_error() -> None:
    ok_res = SecurityConfigScanner(
        FakeSecurityProvider(
            data=SecurityConfigData(defender=DefenderConfig(status="OK", realtime_protection=True))
        )
    ).scan()
    assert ok_res.status == ScanStatus.OK

    denied = SecurityConfigScanner(
        FakeSecurityProvider(error=PermissionDeniedError("Security", "Access is denied"))
    ).scan()
    assert denied.status == ScanStatus.PERMISSION_DENIED

    err = SecurityConfigScanner(FakeSecurityProvider(error=RuntimeError("CIM failure"))).scan()
    assert err.status == ScanStatus.UNAVAILABLE
