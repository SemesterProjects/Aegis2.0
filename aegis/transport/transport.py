"""Transport client protocol and exponential-backoff retrying wrapper."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol

from aegis.uem import Event


class Client(Protocol):
    def send(self, events: list[Event]) -> None: ...

    def close(self) -> None: ...


@dataclass
class RetryConfig:
    initial: float = 0.01
    max_delay: float = 0.1
    attempts: int = 3

    def normalized(self) -> RetryConfig:
        initial = max(0.001, self.initial)
        max_delay = max(initial, self.max_delay)
        attempts = max(1, self.attempts)
        return RetryConfig(initial=initial, max_delay=max_delay, attempts=attempts)


class RetryingClient:
    """Retries transport sends with exponential backoff."""

    def __init__(self, client: Client, config: RetryConfig | None = None) -> None:
        self.client = client
        self.config = (config or RetryConfig()).normalized()

    def send(
        self,
        events: list[Event],
        stop_event: threading.Event | None = None,
    ) -> None:
        delay = self.config.initial
        last_error: Exception | None = None
        for _ in range(self.config.attempts):
            try:
                self.client.send(events)
                return
            except Exception as exc:
                last_error = exc
            if stop_event is not None:
                if stop_event.wait(delay):
                    raise TimeoutError("transport send cancelled") from last_error
            else:
                threading.Event().wait(delay)
            if delay < self.config.max_delay / 2:
                delay *= 2
            else:
                delay = self.config.max_delay
        raise last_error or RuntimeError("transport send failed")

    def close(self) -> None:
        self.client.close()
