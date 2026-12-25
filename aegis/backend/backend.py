"""Backend ingestion and time-series store protocols."""

from __future__ import annotations

from typing import Protocol

from aegis.uem import Event


class KafkaProducer(Protocol):
    def produce(self, events: list[Event]) -> None: ...


class ClickHouseStore(Protocol):
    def insert(self, event: Event) -> None: ...

    def query_by_event_type(self, event_type: str) -> list[Event]: ...
