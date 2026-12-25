"""Scanner 12: OS-independent Installed Software Scanner and data models."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import (
    PermissionDeniedError,
    ScanResult,
    ScanStatus,
    utc_now_iso,
)

logger = get_logger("scanners.installed_software")


@dataclass
class InstalledApp:
    name: str = ""
    version: str = ""
    publisher: str = ""
    install_location: str = ""
    install_date: str = ""
    architecture: str = ""
    registry_key: str = ""
    uninstall_string: str = ""
    executable_path: str = ""
    executable_exists: bool | None = None
    is_update: bool = False
    signature_status: str = "UNAVAILABLE"
    signer: str = ""


@dataclass
class InstalledSoftwareData:
    applications: list[InstalledApp] = field(default_factory=list)
    total_applications: int = 0
    missing_executables: int = 0
    unsigned_applications: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class InstalledSoftwareProvider(Protocol):
    """Platform adapter contract for collecting installed software inventory."""

    source_os: str

    def collect(self) -> InstalledSoftwareData: ...


class InstalledSoftwareScanner:
    """Scanner 12: Collects installed software, versions, publishers, and missing binaries."""

    name = "installed_software_scanner"

    def __init__(self, provider: InstalledSoftwareProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            for app in data.applications:
                if app.uninstall_string:
                    app.uninstall_string = redact_sensitive_arguments(app.uninstall_string)

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (apps=%d, missing=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_applications,
                data.missing_executables,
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
