"""Bounded in-memory buffer with idempotency, backpressure, retry/backoff, and status tracking."""

from __future__ import annotations

import collections
import threading
import time
from dataclasses import dataclass
from typing import Any

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.storage.interface import MonitoringStore
from aegis.monitoring.uem.schema import NormalizedBundle

logger = get_logger("continuous.buffer")


@dataclass
class _PendingItem:
    bundle: NormalizedBundle
    report: ScanRunReport | None


class BufferedStoreWriter:
    """Queues NormalizedBundles and flushes them to MonitoringStore with retries."""

    def __init__(
        self,
        store: MonitoringStore,
        *,
        max_buffer_size: int = 200,
        retry_attempts: int = 3,
        retry_backoff_seconds: float = 0.2,
        reject_on_full: bool = False,
    ) -> None:
        self.store = store
        self.max_buffer_size = max(1, max_buffer_size)
        self.retry_attempts = max(1, retry_attempts)
        self.retry_backoff_seconds = max(0.01, retry_backoff_seconds)
        self.reject_on_full = reject_on_full
        self._lock = threading.RLock()
        self._buffer: collections.deque[_PendingItem] = collections.deque()
        self._seen_run_ids: collections.deque[str] = collections.deque(maxlen=10000)
        self._seen_set: set[str] = set()
        self.dropped_count = 0
        self.persisted_count = 0
        self.delivery_status: dict[str, dict[str, Any]] = {}

    def pending_count(self) -> int:
        with self._lock:
            return len(self._buffer)

    def submit(
        self,
        bundle: NormalizedBundle,
        report: ScanRunReport | None = None,
    ) -> bool:
        """Enqueue a bundle and attempt immediate flush with retries.

        Returns True if persisted immediately, False if retained/rejected/duplicate.
        """
        with self._lock:
            if bundle.run_id in self._seen_set:
                self.delivery_status[bundle.run_id] = {
                    "status": "DUPLICATE_IGNORED",
                    "error": None,
                }
                return True

            if len(self._buffer) >= self.max_buffer_size:
                if self.reject_on_full:
                    self.delivery_status[bundle.run_id] = {
                        "status": "REJECTED_BACKPRESSURE",
                        "error": f"buffer full ({self.max_buffer_size})",
                    }
                    return False
                self._buffer.popleft()
                self.dropped_count += 1
                logger.warning(
                    "Continuous buffer full (%d); dropped oldest pending bundle",
                    self.max_buffer_size,
                )

            if len(self._seen_run_ids) == self._seen_run_ids.maxlen:
                evicted = self._seen_run_ids[0]
                self._seen_set.discard(evicted)
            self._seen_run_ids.append(bundle.run_id)
            self._seen_set.add(bundle.run_id)

            self._buffer.append(_PendingItem(bundle=bundle, report=report))
            self.delivery_status[bundle.run_id] = {"status": "QUEUED", "error": None}
        return self.flush()

    def flush(self) -> bool:
        """Flush all pending bundles in FIFO order with exponential backoff."""
        with self._lock:
            while self._buffer:
                item = self._buffer[0]
                ok, last_err = self._save_with_retry(item)
                if not ok:
                    self.delivery_status[item.bundle.run_id] = {
                        "status": "FAILED_RETRY_PENDING",
                        "error": last_err,
                    }
                    return False
                self._buffer.popleft()
                self.persisted_count += 1
                self.delivery_status[item.bundle.run_id] = {
                    "status": "DELIVERED",
                    "error": None,
                }
            return True

    def _save_with_retry(self, item: _PendingItem) -> tuple[bool, str | None]:
        delay = self.retry_backoff_seconds
        last_err: str | None = None
        for attempt in range(1, self.retry_attempts + 1):
            try:
                self.store.save_bundle(item.bundle, report=item.report)
                return True, None
            except Exception as exc:
                last_err = str(exc)
                logger.warning(
                    "SQLite save attempt %d/%d failed for run %s: %s",
                    attempt,
                    self.retry_attempts,
                    item.bundle.run_id,
                    exc,
                )
                reconnect_fn = getattr(self.store, "reconnect", None)
                if callable(reconnect_fn) and attempt < self.retry_attempts:
                    try:
                        reconnect_fn()
                    except Exception as rec_exc:
                        logger.warning("SQLite reconnect attempt failed: %s", rec_exc)
                if attempt < self.retry_attempts:
                    time.sleep(delay)
                    delay *= 2
        return False, last_err
