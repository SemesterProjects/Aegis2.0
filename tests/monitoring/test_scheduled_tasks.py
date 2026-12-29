"""Unit tests for Scanner 10: Scheduled Tasks Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.scheduled_tasks import (
    ScheduledTaskInfo,
    ScheduledTasksData,
    ScheduledTasksScanner,
    is_unusual_task_location,
)


@dataclass
class FakeTasksProvider:
    data: ScheduledTasksData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> ScheduledTasksData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def test_unusual_task_location_and_redaction() -> None:
    assert is_unusual_task_location(r"C:\Users\Admin\AppData\Local\Temp\evil.exe") is True
    assert is_unusual_task_location(r"C:\Windows\System32\schtasks.exe") is False

    data = ScheduledTasksData(
        tasks=[
            ScheduledTaskInfo(
                name="SuspiciousUpdate",
                state="Ready",
                executable_path=r"C:\Windows\Temp\runner.exe",
                arguments="--token=secret123 --silent",
                triggers=["LogonTrigger"],
            )
        ],
        total_tasks=1,
        enabled_tasks=1,
    )
    res = ScheduledTasksScanner(FakeTasksProvider(data=data)).scan()
    assert res.status == ScanStatus.OK
    assert res.data["unusual_location_tasks"] == 1
    assert "secret123" not in res.data["tasks"][0]["arguments"]
    assert "[REDACTED]" in res.data["tasks"][0]["arguments"]
    assert json.loads(json.dumps(res.to_dict()))["status"] == "OK"


def test_scheduled_tasks_empty_partial_and_errors() -> None:
    assert ScheduledTasksScanner(FakeTasksProvider(data=ScheduledTasksData())).scan().status == ScanStatus.OK
    assert (
        ScheduledTasksScanner(
            FakeTasksProvider(data=ScheduledTasksData(warnings=["TaskInfo failed"]))
        ).scan().status
        == ScanStatus.PARTIAL
    )
    assert (
        ScheduledTasksScanner(
            FakeTasksProvider(error=PermissionDeniedError("Tasks", "Access is denied"))
        ).scan().status
        == ScanStatus.PERMISSION_DENIED
    )
    assert (
        ScheduledTasksScanner(FakeTasksProvider(error=TimeoutError("Timed out"))).scan().status
        == ScanStatus.UNAVAILABLE
    )
