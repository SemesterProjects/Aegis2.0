"""Offline ring-buffer fallback transport with observable status and clean shutdown."""

from __future__ import annotations

import threading
from typing import Protocol

from aegis.monitoring.logging_config import get_logger
from aegis.transport.transport import Client
from aegis.uem import Event

logger = get_logger("transport.fallback")


class RingBuffer(Protocol):
    def append(self, event: Event) -> None: ...

    def pending(self, limit: int) -> list[Event]: ...

    def mark_delivered(self, event_id: str) -> None: ...


class FallbackTransport:
    """Buffers events in a RingBuffer when the upstream transport fails."""

    def __init__(self, client: Client, buffer: RingBuffer) -> None:
        self.client = client
        self.buffer = buffer
        self._connected = False
        self._stop_event = threading.Event()
        self._reconnect_thread: threading.Thread | None = None
        self.last_error: str | None = None
        self.delivery_failures = 0

    @property
    def connected(self) -> bool:
        return self._connected

    def send(self, events: list[Event]) -> None:
        try:
            self.flush()
            self.client.send(events)
            self._connected = True
            self.last_error = None
        except Exception as exc:
            self._connected = False
            self.delivery_failures += 1
            self.last_error = str(exc)
            for event in events:
                self.buffer.append(event)
            raise TimeoutError(
                f"cloud transport unavailable; {len(events)} event(s) buffered locally: {exc}"
            ) from exc

        for event in events:
            try:
                self.buffer.mark_delivered(event.event_id)
            except Exception as mark_exc:
                self.last_error = f"mark_delivered failed for {event.event_id}: {mark_exc}"
                logger.warning(self.last_error)

    def flush(self) -> None:
        pending = self.buffer.pending(100)
        if not pending:
            return
        self.client.send(pending)
        for event in pending:
            self.buffer.mark_delivered(event.event_id)
        self._connected = True
        self.last_error = None

    def start_reconnect(
        self,
        stop_event: threading.Event | None = None,
        interval: float = 1.0,
    ) -> None:
        if stop_event is not None:
            self._stop_event = stop_event
        else:
            self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(interval):
                if not self._connected:
                    try:
                        self.flush()
                    except Exception as exc:
                        self.last_error = str(exc)

        self._reconnect_thread = threading.Thread(
            target=_loop,
            daemon=True,
            name="aegis-transport-reconnect",
        )
        self._reconnect_thread.start()

    def close(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._reconnect_thread is not None:
            self._reconnect_thread.join(timeout=timeout)
            self._reconnect_thread = None
        self.client.close()
