"""Continuous file telemetry collector."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from aegis.collector.types import FileEvent, RawEvent, Severity


class FileCollector:
    """Reads FileEvent items from a Queue and emits RawEvent telemetry."""

    def __init__(
        self,
        events: queue.Queue[FileEvent | None],
        entropy_threshold: float = 7.5,
        velocity_threshold: float = 50.0,
        canary_paths: list[str] | None = None,
    ) -> None:
        self.events = events
        self.entropy_threshold = entropy_threshold or 7.5
        self.velocity_threshold = velocity_threshold or 50.0
        self.canary_paths = list(canary_paths or [])

    def name(self) -> str:
        return "FileCollector"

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
            severity = Severity.BENIGN
            if (
                event.entropy_score >= self.entropy_threshold
                or event.write_velocity_events_per_sec >= self.velocity_threshold
                or event.is_canary
            ):
                severity = Severity.CRITICAL
            if event.action == "CREATE":
                event_type = "FILE_CREATE"
            elif event.action == "DELETE":
                event_type = "FILE_DELETE"
            else:
                event_type = "FILE_MODIFY"
            emit(RawEvent(type=event_type, severity=severity, payload=event))
