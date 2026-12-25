"""Dual-Path engine combining synchronous Fast Path and async Slow Path."""

from __future__ import annotations

import threading

from aegis.engine.fastpath import FastPath
from aegis.engine.rules import Alert
from aegis.engine.slowpath import SlowPath
from aegis.uem import Event


class DualPathEngine:
    """Processes events through both deterministic FastPath and batching SlowPath."""

    def __init__(self, fast: FastPath, slow: SlowPath | None = None) -> None:
        self.fast = fast
        self.slow = slow

    def start(self, stop_event: threading.Event | None = None) -> None:
        if self.slow is not None:
            self.slow.start(stop_event)

    def process(self, event: Event) -> tuple[list[Alert], bool]:
        alerts = self.fast.evaluate(event)
        queued = self.slow is not None and self.slow.enqueue(event)
        return alerts, queued

    def stop(self) -> None:
        if self.slow is not None:
            self.slow.stop()
