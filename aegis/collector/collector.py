"""Runtime orchestrator for continuous telemetry collectors."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from aegis.collector.pipeline import Pipeline
from aegis.collector.types import Collector


@dataclass
class EventBatch:
    source: str
    events: list[Any] = field(default_factory=list)


@dataclass
class PipelineOutput:
    events: list[EventBatch] = field(default_factory=list)
    errors: list[Exception] = field(default_factory=list)


class Runtime:
    """Starts and stops a set of continuous collectors feeding a Pipeline."""

    def __init__(self, pipeline: Pipeline, *collectors: Collector) -> None:
        self.pipeline = pipeline
        self.collectors = list(collectors)
        self._stop_event: threading.Event | None = None
        self._threads: list[threading.Thread] = []

    def start(self, stop_event: threading.Event | None = None) -> None:
        self._stop_event = stop_event if stop_event is not None else threading.Event()
        self._threads = []
        for collector in self.collectors:
            thread = threading.Thread(
                target=self._run_collector,
                args=(collector, self._stop_event),
                daemon=True,
                name=f"aegis-{collector.name()}",
            )
            self._threads.append(thread)
            thread.start()

    def _run_collector(self, collector: Collector, stop_event: threading.Event) -> None:
        collector.start(stop_event, self.pipeline.process)

    def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        first_error: Exception | None = None
        for collector in self.collectors:
            try:
                collector.stop()
            except Exception as exc:
                if first_error is None:
                    first_error = RuntimeError(f"{collector.name()}: {exc}")
        for thread in self._threads:
            thread.join()
        if first_error is not None:
            raise first_error
