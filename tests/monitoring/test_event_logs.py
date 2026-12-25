"""Unit tests for Scanner 11: Windows Event Log Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.event_logs import (
    EventLogRecord,
    EventLogsData,
    EventLogScanner,
)


@dataclass
class FakeEventLogProvider:
    data: EventLogsData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> EventLogsData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def test_event_log_scanner_ok_redacts_messages() -> None:
    data = EventLogsData(
        lookback_hours=24,
        logs_queried=["System"],
        events=[
            EventLogRecord(
                event_id=7045,
                provider="Service Control Manager",
                timestamp_utc="2026-12-24T18:00:00Z",
                severity="Information",
                log_name="System",
                message="Service installed with --password=secret123",
            )
        ],
        total_events=1,
    )
    res = EventLogScanner(FakeEventLogProvider(data=data)).scan()
    assert res.status == ScanStatus.OK
    assert "secret123" not in res.data["events"][0]["message"]
    assert "[REDACTED]" in res.data["events"][0]["message"]
    assert json.loads(json.dumps(res.to_dict()))["status"] == "OK"


def test_event_log_scanner_partial_empty_and_errors() -> None:
    empty = EventLogScanner(FakeEventLogProvider(data=EventLogsData())).scan()
    assert empty.status == ScanStatus.OK

    partial = EventLogScanner(
        FakeEventLogProvider(data=EventLogsData(warnings=["Security: UnauthorizedAccessException"]))
    ).scan()
    assert partial.status == ScanStatus.PARTIAL

    denied = EventLogScanner(
        FakeEventLogProvider(error=PermissionDeniedError("EventLog", "Access is denied"))
    ).scan()
    assert denied.status == ScanStatus.PERMISSION_DENIED

    err = EventLogScanner(FakeEventLogProvider(error=RuntimeError("EventLog service stopped"))).scan()
    assert err.status == ScanStatus.UNAVAILABLE
