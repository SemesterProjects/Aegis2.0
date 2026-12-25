"""Scanner 1: OS-independent System Information Scanner and data models."""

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

logger = get_logger("scanners.system_info")


def format_uptime(seconds: float) -> str:
    """Convert uptime seconds into a readable string like '2d 4h 15m 9s'."""
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


@dataclass
class CPUInfo:
    model: str = ""
    architecture: str = ""
    physical_cores: int | None = None
    logical_cores: int | None = None
    current_mhz: float | None = None
    max_mhz: float | None = None


@dataclass
class RAMInfo:
    total_bytes: int = 0
    available_bytes: int = 0
    used_bytes: int = 0
    percent_used: float = 0.0


@dataclass
class DiskInfo:
    device: str = ""
    mountpoint: str = ""
    filesystem: str = ""
    total_bytes: int = 0
    used_bytes: int = 0
    free_bytes: int = 0
    percent_used: float = 0.0


@dataclass
class BootInfo:
    boot_time_utc: str = ""
    uptime_seconds: int = 0
    uptime_human: str = ""
    firmware_type: str | None = None
    secure_boot_enabled: bool | None = None


@dataclass
class SystemInfoData:
    hostname: str = ""
    os_name: str = ""
    os_edition: str = ""
    os_version: str = ""
    os_build: str = ""
    os_architecture: str = ""
    domain_or_workgroup: str = ""
    timezone_name: str = ""
    cpu: CPUInfo = field(default_factory=CPUInfo)
    ram: RAMInfo = field(default_factory=RAMInfo)
    disks: list[DiskInfo] = field(default_factory=list)
    boot: BootInfo = field(default_factory=BootInfo)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        # Keep warnings at the ScanResult level to avoid duplicating them.
        payload.pop("warnings", None)
        return payload


class SystemInfoProvider(Protocol):
    """Platform adapter contract for collecting raw system information."""

    source_os: str

    def collect(self) -> SystemInfoData: ...


class SystemInfoScanner:
    """Scanner 1: Collects baseline system hardware, OS, and boot metadata."""

    name = "system_info_scanner"

    def __init__(self, provider: SystemInfoProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            info = self.provider.collect()
            warnings = list(info.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                len(warnings),
            )
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=status,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                data=info.to_dict(),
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
