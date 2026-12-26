"""In-memory mock implementations for Kafka and ClickHouse backends."""

from __future__ import annotations

import threading

from aegis.uem import Event


class MockKafka:
    """DEVELOPMENT / TEST MOCK ONLY — Thread-safe in-memory Kafka producer mock."""

    IS_MOCK = True

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.batches: list[list[Event]] = []

    def produce(self, events: list[Event]) -> None:
        with self._lock:
            self.batches.append(list(events))

    def count(self) -> int:
        with self._lock:
            return sum(len(batch) for batch in self.batches)


class MockClickHouse:
    """DEVELOPMENT / TEST MOCK ONLY — Thread-safe in-memory ClickHouse store mock."""

    IS_MOCK = True

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.events: list[Event] = []

    def insert(self, event: Event) -> None:
        with self._lock:
            self.events.append(event)

    def query_by_event_type(self, event_type: str) -> list[Event]:
        with self._lock:
            return [event for event in self.events if event.event_type == event_type]

    def count(self) -> int:
        with self._lock:
            return len(self.events)
