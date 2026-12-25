"""Offline ring-buffer fallback transport with reconnect flushing."""

from __future__ import annotations

import threading
from typing import Protocol

from aegis.transport.transport import Client
from aegis.uem import Event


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
        self._reconnect_thread: threading.Thread | None = None

    def send(self, events: list[Event]) -> None:
        try:
            self.flush()
            self.client.send(events)
            self._connected = True
            for event in events:
                try:
                    self.buffer.mark_delivered(event.event_id)
                except Exception:
                    pass
            return
        except Exception:
            pass

        self._connected = False
        for event in events:
            self.buffer.append(event)
        raise TimeoutError("cloud transport unavailable; events buffered locally")

    def flush(self) -> None:
        pending = self.buffer.pending(100)
        if not pending:
            return
        self.client.send(pending)
        for event in pending:
            self.buffer.mark_delivered(event.event_id)
        self._connected = True

    def start_reconnect(self, stop_event: threading.Event, interval: float = 1.0) -> None:
        def _loop() -> None:
            while not stop_event.wait(interval):
                if not self._connected:
                    try:
                        self.flush()
                    except Exception:
                        pass

        self._reconnect_thread = threading.Thread(
            target=_loop,
            daemon=True,
            name="aegis-transport-reconnect",
        )
        self._reconnect_thread.start()

    def close(self) -> None:
        self.client.close()
