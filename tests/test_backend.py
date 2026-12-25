from aegis.backend import KafkaAdapter, MockClickHouse, MockKafka
from aegis.uem import Architecture, Event, EventCategory, Host, OSType, new_event


def _test_event(event_type: str) -> Event:
    return new_event(
        "agent-1",
        "tenant-1",
        event_type,
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(
            hostname="host",
            os_type=OSType.WINDOWS,
            os_version="11",
            architecture=Architecture.X64,
        ),
        {"ok": True},
    )


def test_end_to_end_kafka_and_clickhouse_mocks() -> None:
    kafka = MockKafka()
    clickhouse = MockClickHouse()
    adapter = KafkaAdapter(kafka, clickhouse)
    events = [_test_event("PROCESS_START"), _test_event("FILE_MODIFY")]

    adapter.ingest(events)

    assert kafka.count() == 2
    assert clickhouse.count() == 2
    processes = clickhouse.query_by_event_type("PROCESS_START")
    assert len(processes) == 1
