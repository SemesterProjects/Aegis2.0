"""Continuous network telemetry collector."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from aegis.collector.types import NetworkEvent, RawEvent, Severity


class NetworkCollector:
    """Reads NetworkEvent items from a Queue and emits RawEvent telemetry."""

    def __init__(self, events: queue.Queue[NetworkEvent | None]) -> None:
        self.events = events

    def name(self) -> str:
        return "NetworkCollector"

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
            event_type = "DNS_QUERY" if (event.protocol == "DNS" or event.dns_query) else "SOCKET_CONNECT"
            emit(RawEvent(type=event_type, severity=Severity.BENIGN, payload=event))
