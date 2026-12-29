"""Continuous registry telemetry collector."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from aegis.collector.types import RawEvent, RegistryEvent, Severity


class RegistryCollector:
    """Reads RegistryEvent items from a Queue and emits RawEvent telemetry."""

    def __init__(self, events: queue.Queue[RegistryEvent | None]) -> None:
        self.events = events

    def name(self) -> str:
        return "RegistryCollector"

    def stop(self) -> None:
        return None

    def start(self, stop_event: threading.Event, emit: Callable[[RawEvent], None]) -> None:
        while not stop_event.is_set():
            try:
                event = self.events.get(timeout=0.02)
            except queue.Empty:
                continue
            if event is None:
                return
            severity = Severity.MEDIUM if event.persistence else Severity.BENIGN
            emit(RawEvent(type="REGISTRY_MODIFY", severity=severity, payload=event))
