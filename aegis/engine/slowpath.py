"""Asynchronous batching Slow Path transport forwarder."""

from __future__ import annotations

import queue
import threading
import time
from typing import Protocol

from aegis.uem import Event


class SlowTransport(Protocol):
    def send(self, events: list[Event]) -> None: ...


class SlowPath:
    """Buffers events and flushes them in batches on a background thread."""

    def __init__(
        self,
        transport: SlowTransport,
        queue_size: int = 100,
        max_batch: int = 10,
        flush_rate: float = 0.05,
    ) -> None:
        self.transport = transport
        self._queue: queue.Queue[Event] = queue.Queue(maxsize=max(1, queue_size))
        self.max_batch = max(1, max_batch)
        self.flush_rate = max(0.001, flush_rate)
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None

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

        def flush() -> None:
            nonlocal batch, last_flush
            if not batch:
                return
            try:
                self.transport.send(list(batch))
            except Exception:
                return
            batch = []
            last_flush = time.monotonic()

        while not stop_event.is_set():
            remaining = max(0.001, self.flush_rate - (time.monotonic() - last_flush))
            try:
                event = self._queue.get(timeout=remaining)
                batch.append(event)
                if len(batch) >= self.max_batch:
                    flush()
            except queue.Empty:
                flush()
        # Drain remaining queued events before final flush
        while True:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        flush()

    def enqueue(self, event: Event) -> bool:
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            return False

    def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._thread is not None:
            self._thread.join()
