from pathlib import Path

import pytest

from aegis.storage import open_ring_buffer
from aegis.uem import Architecture, Event, EventCategory, Host, OSType, ValidationError, new_event


def _test_host() -> Host:
    return Host(
        hostname="host",
        ip_address="127.0.0.1",
        os_type=OSType.WINDOWS,
        os_version="11",
        architecture=Architecture.X64,
    )


def test_ring_buffer_evicts_oldest_and_marks_delivered(tmp_path: Path) -> None:
    with open_ring_buffer(tmp_path / "aegis.db", 3) as ring:
        for i in range(5):
            event = new_event(
                "agt-1",
                "tenant-1",
                "PROCESS_START",
                EventCategory.CONTINUOUS_TELEMETRY,
                _test_host(),
                {"pid": i},
            )
            ring.append(event)

        assert ring.count() == 3
        pending = ring.pending(10)
        assert len(pending) == 3

        ring.mark_delivered(pending[0].event_id)
        pending = ring.pending(10)
        assert len(pending) == 2


def test_ring_buffer_deduplicates_event_id(tmp_path: Path) -> None:
    with open_ring_buffer(tmp_path / "aegis.db", 10) as ring:
        event = new_event(
            "agt-1",
            "tenant-1",
            "FILE_MODIFY",
            EventCategory.CONTINUOUS_TELEMETRY,
            _test_host(),
            {"path": r"C:\Windows\System32\drivers"},
        )
        ring.append(event)
        ring.append(event)
        assert ring.count() == 1


def test_ring_buffer_rejects_invalid_capacity(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        open_ring_buffer(tmp_path / "aegis.db", 0)


def test_ring_buffer_rejects_invalid_event(tmp_path: Path) -> None:
    with open_ring_buffer(tmp_path / "aegis.db", 10) as ring:
        event = Event(event_id="bad", payload=b"{}")
        with pytest.raises(ValidationError):
            ring.append(event)
