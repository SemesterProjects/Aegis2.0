"""Continuous process telemetry collector."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from aegis.collector.types import ProcessEvent, RawEvent, Severity


class ProcessCollector:
    """Reads ProcessEvent items from a Queue and emits RawEvent telemetry."""

    def __init__(self, events: queue.Queue[ProcessEvent | None]) -> None:
        self.events = events

    def name(self) -> str:
        return "ProcessCollector"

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
            severity = Severity.CRITICAL if event.injection_indicator else Severity.BENIGN
            event_type = "PROCESS_TERMINATE" if event.action == "TERMINATE" else "PROCESS_START"
            emit(RawEvent(type=event_type, severity=severity, payload=event))
