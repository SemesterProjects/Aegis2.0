"""Scanner 5: OS-independent Startup and Persistence Scanner and data models."""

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

logger = get_logger("scanners.startup")


@dataclass
class StartupEntry:
    """Normalized startup or persistence entry."""

    name: str = ""
    command: str = ""
    executable_path: str = ""
    location: str = ""
    source: str = ""
    scope: str = ""
    enabled: bool | None = None
    executable_exists: bool | None = None
    signature_status: str = "UNAVAILABLE"
    publisher: str = ""


@dataclass
class StartupData:
    """Snapshot of startup applications and persistence entries."""

    entries: list[StartupEntry] = field(default_factory=list)
    total_entries: int = 0
    missing_executables: int = 0
    signed_executables: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class StartupProvider(Protocol):
    """Platform adapter contract for collecting startup/persistence entries."""

    source_os: str

    def collect(self) -> StartupData: ...


class StartupScanner:
    """Scanner 5: Collects startup apps, Run/RunOnce keys, and missing binaries."""

    name = "startup_scanner"

    def __init__(self, provider: StartupProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            for entry in data.entries:
                if entry.command:
                    entry.command = redact_sensitive_arguments(entry.command)

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (entries=%d, missing=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_entries,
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
