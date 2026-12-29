"""Asynchronous batching Slow Path transport forwarder with bounded backlog."""

from __future__ import annotations

import queue
import threading
import time
from typing import Protocol

from aegis.monitoring.logging_config import get_logger
from aegis.uem import Event

logger = get_logger("engine.slowpath")


class SlowTransport(Protocol):
    def send(self, events: list[Event]) -> None: ...


class SlowPath:
    """Buffers events and flushes them in bounded batches on a background thread."""

    def __init__(
        self,
        transport: SlowTransport,
        queue_size: int = 100,
        max_batch: int = 10,
        flush_rate: float = 0.05,
        *,
        max_pending: int | None = None,
        max_shutdown_retries: int = 2,
    ) -> None:
        self.transport = transport
        self.queue_size = max(1, queue_size)
        self._queue: queue.Queue[Event] = queue.Queue(maxsize=self.queue_size)
        self.max_batch = max(1, max_batch)
        self.max_pending = max(self.max_batch, max_pending if max_pending is not None else self.queue_size)
        self.flush_rate = max(0.001, flush_rate)
        self.max_shutdown_retries = max(1, max_shutdown_retries)
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        self.failed_flushes = 0
        self.dropped_events = 0
        self.last_error: str | None = None

    def start(self, stop_event: threading.Event | None = None) -> None:
        self._stop_event = stop_event if stop_event is not None else threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            args=(self._stop_event,),
            daemon=True,
            name="aegis-slowpath",
        )
        self._thread.start()

    def _run(self, stop_event: threading.Event) -> None:
        batch: list[Event] = []
        last_flush = time.monotonic()

        def flush() -> bool:
            nonlocal batch, last_flush
            if not batch:
                return True
            try:
                self.transport.send(list(batch))
            except Exception as exc:
                self.failed_flushes += 1
                self.last_error = str(exc)
                # Keep batch bounded so prolonged outages cannot cause unbounded RAM growth
                if len(batch) > self.max_pending:
                    overflow = len(batch) - self.max_pending
                    batch = batch[overflow:]
                    self.dropped_events += overflow
                return False
            batch = []
            last_flush = time.monotonic()
            self.last_error = None
            return True

        while not stop_event.is_set():
            remaining = max(0.001, self.flush_rate - (time.monotonic() - last_flush))
            if len(batch) >= self.max_pending:
                # Backpressure: retry flushing existing bounded batch before draining more
                stop_event.wait(self.flush_rate)
                flush()
                continue
            try:
                event = self._queue.get(timeout=remaining)
                batch.append(event)
                if len(batch) >= self.max_batch:
                    flush()
            except queue.Empty:
                flush()

        # Drain remaining queued events (bounded) and retry flush on shutdown
        while len(batch) < self.max_pending:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        for _ in range(self.max_shutdown_retries):
            if flush():
                break
            time.sleep(0.01)

    def enqueue(self, event: Event) -> bool:
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            return False

    def stop(self, timeout: float = 5.0) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
