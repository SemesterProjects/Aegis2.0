"""Continuous authentication telemetry collector."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from aegis.collector.types import AuthEvent, RawEvent, Severity


class AuthCollector:
    """Reads AuthEvent items from a Queue and emits RawEvent telemetry."""

    def __init__(self, events: queue.Queue[AuthEvent | None]) -> None:
        self.events = events

    def name(self) -> str:
        return "AuthCollector"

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
            severity = (
                Severity.HIGH
                if (event.privilege_change or event.token_manipulation)
                else Severity.BENIGN
            )
            emit(RawEvent(type=f"AUTH_{event.action}", severity=severity, payload=event))
