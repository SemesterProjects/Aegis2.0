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


def test_real_grpc_streaming_ack_disconnect_and_fallback_close() -> None:
    from concurrent import futures

    import grpc

    from aegis.transport.grpc import dial_insecure
    from aegis.transport.proto import aegis_pb2, aegis_pb2_grpc

    received_ids: list[str] = []

    class _Servicer(aegis_pb2_grpc.AegisTransportServicer):
        def StreamEvents(self, request_iterator, context):
            for batch in request_iterator:
                ids = [e.event_id for e in batch.events]
                received_ids.extend(ids)
                yield aegis_pb2.Ack(event_ids=ids)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    aegis_pb2_grpc.add_AegisTransportServicer_to_server(_Servicer(), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()

    ring = MemoryRing()
    client = dial_insecure(f"127.0.0.1:{port}", timeout=5.0)
    fallback = FallbackTransport(client, ring)
    try:
        evt1 = _test_event("real-grpc-1")
        fallback.send([evt1])
        assert evt1.event_id in received_ids
        assert evt1.event_id in client.last_acked_ids
        assert fallback.connected is True

        # Stop server to simulate disconnect -> FallbackTransport buffers locally
        server.stop(0).wait()
        evt2 = _test_event("real-grpc-offline")
        with pytest.raises(TimeoutError):
            fallback.send([evt2])
        assert fallback.connected is False
        assert fallback.delivery_failures == 1
        assert len(ring.pending(10)) == 1
    finally:
        fallback.start_reconnect(interval=0.05)
        fallback.close(timeout=2.0)
        assert fallback._reconnect_thread is None
