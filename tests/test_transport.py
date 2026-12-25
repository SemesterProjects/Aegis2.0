import pytest

from aegis.transport import FallbackTransport, MockGRPCClient, RetryConfig, RetryingClient
from aegis.uem import Architecture, Event, EventCategory, Host, OSType, new_event


class MemoryRing:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self.delivered: set[str] = set()

    def append(self, event: Event) -> None:
        self.events.append(event)

    def pending(self, limit: int) -> list[Event]:
        return [e for e in self.events if e.event_id not in self.delivered][:limit]

    def mark_delivered(self, event_id: str) -> None:
        self.delivered.add(event_id)


def _test_event(event_tag: str) -> Event:
    return new_event(
        "agent-1",
        "tenant-1",
        "PROCESS_START",
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(
            hostname="host",
            os_type=OSType.WINDOWS,
            os_version="11",
            architecture=Architecture.X64,
        ),
        {"id": event_tag},
    )


def test_fallback_and_reconnect_flush() -> None:
    ring = MemoryRing()
    mock = MockGRPCClient(connected=False)
    fallback = FallbackTransport(mock, ring)
    event = _test_event("offline")

    with pytest.raises(TimeoutError):
        fallback.send([event])
    assert len(ring.pending(100)) == 1

    mock.connected = True
    fallback.flush()
    assert len(mock.events) == 1
    assert len(ring.pending(100)) == 0


def test_retry_backoff() -> None:
    mock = MockGRPCClient(connected=False)
    client = RetryingClient(
        mock,
        RetryConfig(initial=0.001, max_delay=0.004, attempts=3),
    )
    with pytest.raises(ConnectionError):
        client.send([_test_event("retry")])
