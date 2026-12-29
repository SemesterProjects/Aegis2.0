"""Scanner 8: OS-independent Security Configuration Scanner and data models."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import (
    PermissionDeniedError,
    ScanResult,
    ScanStatus,
    utc_now_iso,
)

logger = get_logger("scanners.security_config")


@dataclass
class DefenderConfig:
    status: str = "UNAVAILABLE"
    service_status: str = ""
    realtime_protection: bool | None = None
    tamper_protection: bool | None = None
    antivirus_signature_version: str = ""
    antivirus_signature_last_updated: str = ""
    reason_code: str = ""


@dataclass
class UACConfig:
    status: str = "UNAVAILABLE"
    enabled: bool | None = None
    level: str = "UNKNOWN"


@dataclass
class BitLockerVolume:
    mount_point: str = ""
    protection_status: str = "UNKNOWN"
    encryption_percentage: float | None = None
    status: str = "UNAVAILABLE"


@dataclass
class WindowsUpdateConfig:
    status: str = "UNAVAILABLE"
    service_status: str = ""
    pending_reboot: bool | None = None
    last_installed_date: str = ""
    pending_updates_count: int | None = None


@dataclass
class SmartScreenConfig:
    status: str = "UNAVAILABLE"
    level: str = "UNKNOWN"


@dataclass
class SecurityServiceStatus:
    name: str = ""
    status: str = "UNAVAILABLE"
    start_type: str = ""


@dataclass
class SecurityConfigData:
    defender: DefenderConfig = field(default_factory=DefenderConfig)
    security_center_status: str = "UNAVAILABLE"
    registered_antivirus: list[str] = field(default_factory=list)
    uac: UACConfig = field(default_factory=UACConfig)
    secure_boot_enabled: bool | None = None
    bitlocker_volumes: list[BitLockerVolume] = field(default_factory=list)
    windows_update: WindowsUpdateConfig = field(default_factory=WindowsUpdateConfig)
    smartscreen: SmartScreenConfig = field(default_factory=SmartScreenConfig)
    security_services: list[SecurityServiceStatus] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class SecurityConfigProvider(Protocol):
    """Platform adapter contract for collecting endpoint security posture."""

    source_os: str

    def collect(self) -> SecurityConfigData: ...


class SecurityConfigScanner:
    """Scanner 8: Collects Defender, UAC, Secure Boot, BitLocker, Update, and SmartScreen posture."""

    name = "security_config_scanner"

    def __init__(self, provider: SecurityConfigProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (defender=%s, uac=%s, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.defender.status,
                data.uac.level,
                len(warnings),
            )
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=status,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                data=data.to_dict(),
                warnings=warnings,
                reason_code=reason_code,
            )
        except PermissionDeniedError as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.warning("%s permission denied: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.PERMISSION_DENIED,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="PERMISSION_DENIED",
            )
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.error("%s failed: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.UNAVAILABLE,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="COLLECTION_UNAVAILABLE",
            )
