"""Adapters connecting ingestion producers to analytical stores."""

from __future__ import annotations

from aegis.backend.backend import ClickHouseStore, KafkaProducer
from aegis.uem import Event


class KafkaAdapter:
    """Produces batches to Kafka and optionally persists events to ClickHouse."""

    def __init__(
        self,
        producer: KafkaProducer,
        store: ClickHouseStore | None = None,
    ) -> None:
        self.producer = producer
        self.store = store

    def ingest(self, events: list[Event]) -> None:
        self.producer.produce(events)
        if self.store is None:
            return
        for event in events:
            self.store.insert(event)
