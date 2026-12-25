"""Scanner 3: OS-independent Process Scanner and data models."""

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

logger = get_logger("scanners.processes")


@dataclass
class SignatureInfo:
    """Digital signature and publisher metadata for an executable."""

    status: str = "UNAVAILABLE"
    publisher: str = ""


@dataclass
class ProcessInfo:
    """Normalized running process metadata with redacted command line."""

    pid: int = 0
    ppid: int = 0
    name: str = ""
    executable_path: str = ""
    command_line: str = ""
    username: str = ""
    started_at_utc: str = ""
    cpu_percent: float | None = None
    memory_rss_bytes: int | None = None
    memory_percent: float | None = None
    sha256: str = ""
    signature: SignatureInfo = field(default_factory=SignatureInfo)


@dataclass
class ProcessesData:
    """Snapshot of running processes on the endpoint."""

    processes: list[ProcessInfo] = field(default_factory=list)
    total_processes: int = 0
    hashed_executables: int = 0
    signed_executables: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class ProcessProvider(Protocol):
    """Platform adapter contract for collecting running process metadata."""

    source_os: str

    def collect(self) -> ProcessesData: ...


class ProcessScanner:
    """Scanner 3: Collects running processes, hashes, signatures, and redacted args."""

    name = "process_scanner"

    def __init__(self, provider: ProcessProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            # Always enforce command-line redaction at the OS-independent boundary.
            for proc in data.processes:
                if proc.command_line:
                    proc.command_line = redact_sensitive_arguments(proc.command_line)

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (processes=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_processes,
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
