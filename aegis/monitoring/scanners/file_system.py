"""Scanner 9: OS-independent File System Metadata Scanner (allowlist-only)."""

from __future__ import annotations

import os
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

logger = get_logger("scanners.file_system")

EXECUTABLE_AND_SCRIPT_EXTENSIONS = frozenset(
    {".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".msi", ".scr"}
)


def is_path_in_allowlist(path: str, allowed_dirs: list[str]) -> bool:
    """Return True if `path` is inside one of the explicitly allowed directories."""
    norm_path = os.path.normcase(os.path.abspath(path))
    sep = os.sep
    for root in allowed_dirs:
        norm_root = os.path.normcase(os.path.abspath(root))
        if norm_path == norm_root or (norm_path + sep).startswith(norm_root + sep):
            return True
    return False


@dataclass
class FileMetadata:
    name: str = ""
    extension: str = ""
    path: str = ""
    size_bytes: int = 0
    created_at_utc: str = ""
    modified_at_utc: str = ""
    sha256: str = ""
    entropy_score: float | None = None
    is_executable_or_script: bool = False
    is_hidden: bool = False
    is_system: bool = False
    permissions: str = ""
    signature_status: str = "UNAVAILABLE"
    publisher: str = ""


@dataclass
class FileSystemData:
    allowed_directories: list[str] = field(default_factory=list)
    files: list[FileMetadata] = field(default_factory=list)
    total_files: int = 0
    hashed_files: int = 0
    executable_or_script_files: int = 0
    hidden_files: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class FileSystemProvider(Protocol):
    """Platform adapter contract for scanning allowlisted directories."""

    source_os: str

    def collect(self) -> FileSystemData: ...


class FileSystemScanner:
    """Scanner 9: Collects file metadata from explicitly allowlisted directories."""

    name = "file_system_scanner"

    def __init__(self, provider: FileSystemProvider) -> None:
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
                "Finished %s with status=%s in %.2fms (files=%d, hashed=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_files,
                data.hashed_files,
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
