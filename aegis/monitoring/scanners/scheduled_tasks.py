"""Scanner 10: OS-independent Scheduled Tasks Scanner and data models."""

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

logger = get_logger("scanners.scheduled_tasks")

_UNUSUAL_MARKERS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "/tmp/",
)


def is_unusual_task_location(executable_path: str) -> bool:
    """Flag scheduled task executables located in temp/public/downloads directories."""
    norm = (executable_path or "").strip().lower()
    if not norm:
        return False
    return any(marker in norm for marker in _UNUSUAL_MARKERS)


@dataclass
class ScheduledTaskInfo:
    name: str = ""
    path: str = ""
    description: str = ""
    state: str = ""
    executable_path: str = ""
    arguments: str = ""
    triggers: list[str] = field(default_factory=list)
    frequency: str = ""
    run_as_account: str = ""
    last_run_time_utc: str = ""
    next_run_time_utc: str = ""
    last_result: int | None = None
    unusual_location: bool = False


@dataclass
class ScheduledTasksData:
    tasks: list[ScheduledTaskInfo] = field(default_factory=list)
    total_tasks: int = 0
    enabled_tasks: int = 0
    unusual_location_tasks: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class ScheduledTasksProvider(Protocol):
    """Platform adapter contract for collecting scheduled tasks."""

    source_os: str

    def collect(self) -> ScheduledTasksData: ...


class ScheduledTasksScanner:
    """Scanner 10: Collects scheduled tasks, triggers, run-as accounts, and unusual paths."""

    name = "scheduled_tasks_scanner"

    def __init__(self, provider: ScheduledTasksProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            unusual_count = 0
            for task in data.tasks:
                if task.arguments:
                    task.arguments = redact_sensitive_arguments(task.arguments)
                task.unusual_location = is_unusual_task_location(task.executable_path)
                if task.unusual_location:
                    unusual_count += 1
            data.unusual_location_tasks = unusual_count

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (tasks=%d, unusual=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_tasks,
                data.unusual_location_tasks,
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
