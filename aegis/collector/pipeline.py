"""Telemetry redaction, privacy filtering, normalization, Fast Path handoff, and durable buffering."""

from __future__ import annotations

import collections
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Protocol

from aegis.agent import redact_sensitive_arguments
from aegis.collector.types import (
    EventNormalizer,
    FileEvent,
    NetworkEvent,
    ProcessEvent,
    RawEvent,
    RegistryEvent,
)
from aegis.monitoring.logging_config import get_logger
from aegis.uem import Event

logger = get_logger("collector.pipeline")

DEFAULT_ALLOWED_FILE_ROOTS = [
    r"C:\Windows",
    r"C:\ProgramData",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    "/etc",
    "/var",
    "/usr",
    "/opt",
]


class DeliveryStatus(str, Enum):
    FILTERED_OUT = "FILTERED_OUT"
    DUPLICATE_IGNORED = "DUPLICATE_IGNORED"
    QUEUED = "QUEUED"
    FAST_PATH_PROCESSED = "FAST_PATH_PROCESSED"
    FALLBACK_QUEUED = "FALLBACK_QUEUED"
    REJECTED_BACKPRESSURE = "REJECTED_BACKPRESSURE"
    FAILED = "FAILED"


@dataclass
class PipelineDeliveryResult:
    accepted: bool
    status: DeliveryStatus
    event_id: str = ""
    alerts_count: int = 0
    failure_reason: str | None = None


class RingBuffer(Protocol):
    def append(self, event: Event) -> None: ...


class FastPathHandler(Protocol):
    def process(self, event: Event) -> tuple[list[Any], bool]: ...


class Pipeline:
    """Normalizes, filters, durably queues, and routes telemetry events to Fast Path."""

    def __init__(
        self,
        normalizer: EventNormalizer,
        buffer: RingBuffer | None = None,
        allowed_file_roots: list[str] | None = None,
        canary_paths: list[str] | None = None,
        *,
        fast_path: FastPathHandler | None = None,
        fallback_buffer: RingBuffer | None = None,
        max_inflight: int = 10000,
    ) -> None:
        self.normalizer = normalizer
        self.buffer = buffer
        self.fast_path = fast_path
        self.fallback_buffer = fallback_buffer
        self.max_inflight = max(1, max_inflight)
        self.allowed_file_roots = (
            list(allowed_file_roots)
            if allowed_file_roots is not None
            else list(DEFAULT_ALLOWED_FILE_ROOTS)
        )
        self.canary_paths = list(canary_paths or [])
        self._lock = threading.RLock()
        self._seen_event_ids: collections.deque[str] = collections.deque(maxlen=50000)
        self._seen_set: set[str] = set()
        self._inflight_count = 0
        self.delivery_records: dict[str, PipelineDeliveryResult] = {}

    def _is_duplicate(self, event_id: str) -> bool:
        with self._lock:
            if event_id in self._seen_set:
                return True
            if len(self._seen_event_ids) == self._seen_event_ids.maxlen:
                evicted = self._seen_event_ids[0]
                self._seen_set.discard(evicted)
            self._seen_event_ids.append(event_id)
            self._seen_set.add(event_id)
            return False

    def process(self, event: RawEvent) -> None:
        self.process_with_status(event)

    def process_with_status(self, event: RawEvent) -> PipelineDeliveryResult:
        """Process a raw event, durably queue it, and route >=50 severity or all events to Fast Path."""
        event.timestamp = datetime.now(UTC)
        payload = event.payload

        if isinstance(payload, ProcessEvent):
            payload.command_line = redact_sensitive_arguments(payload.command_line)
        elif isinstance(payload, FileEvent):
            payload.path = os.path.normpath(payload.path)
            payload.is_canary = self._is_canary(payload.path)
            if not self._path_allowed(payload.path):
                return PipelineDeliveryResult(
                    accepted=False,
                    status=DeliveryStatus.FILTERED_OUT,
                    failure_reason="path outside allowed roots",
                )
            payload.sha256 = ""
        elif isinstance(payload, NetworkEvent):
            payload.dns_query = _sanitize_dns(payload.dns_query)
        elif isinstance(payload, RegistryEvent):
            payload.value_name = payload.value_name.strip()

        normalized = self.normalizer.normalize(event)

        if self._is_duplicate(normalized.event_id):
            res = PipelineDeliveryResult(
                accepted=False,
                status=DeliveryStatus.DUPLICATE_IGNORED,
                event_id=normalized.event_id,
                failure_reason="duplicate event_id",
            )
            self.delivery_records[normalized.event_id] = res
            return res

        # Enforce bounded backpressure if buffer exposes count()
        if self.buffer is not None and hasattr(self.buffer, "pending"):
            try:
                pending_fn = self.buffer.pending
                if len(pending_fn(self.max_inflight + 1)) >= self.max_inflight:
                    res = PipelineDeliveryResult(
                        accepted=False,
                        status=DeliveryStatus.REJECTED_BACKPRESSURE,
                        event_id=normalized.event_id,
                        failure_reason=f"queue full (limit={self.max_inflight})",
                    )
                    self.delivery_records[normalized.event_id] = res
                    return res
            except Exception:
                pass

        # Durable queue BEFORE acknowledgement
        if self.buffer is not None:
            try:
                self.buffer.append(normalized)
            except Exception as exc:
                logger.error("Durable buffer append failed for %s: %s", normalized.event_id, exc)
                res = PipelineDeliveryResult(
                    accepted=False,
                    status=DeliveryStatus.FAILED,
                    event_id=normalized.event_id,
                    failure_reason=f"buffer append failed: {exc}",
                )
                self.delivery_records[normalized.event_id] = res
                return res

        # Route medium/high/critical (>= 50) and all events to Fast Path when configured
        if self.fast_path is not None:
            try:
                alerts, _ = self.fast_path.process(normalized)
                res = PipelineDeliveryResult(
                    accepted=True,
                    status=DeliveryStatus.FAST_PATH_PROCESSED,
                    event_id=normalized.event_id,
                    alerts_count=len(alerts),
                )
                self.delivery_records[normalized.event_id] = res
                return res
            except Exception as exc:
                logger.warning(
                    "Fast Path failed for %s (severity=%d), routing to fallback: %s",
                    normalized.event_id,
                    int(event.severity),
                    exc,
                )
                if self.fallback_buffer is not None:
                    try:
                        self.fallback_buffer.append(normalized)
                    except Exception as fb_exc:
                        logger.error("Fallback buffer failed: %s", fb_exc)
                res = PipelineDeliveryResult(
                    accepted=True,
                    status=DeliveryStatus.FALLBACK_QUEUED,
                    event_id=normalized.event_id,
                    failure_reason=f"fast path fallback: {exc}",
                )
                self.delivery_records[normalized.event_id] = res
                return res

        res = PipelineDeliveryResult(
            accepted=True,
            status=DeliveryStatus.QUEUED,
            event_id=normalized.event_id,
        )
        self.delivery_records[normalized.event_id] = res
        return res

    def _is_canary(self, path: str) -> bool:
        clean = os.path.normpath(path).lower()
        return any(os.path.normpath(canary).lower() == clean for canary in self.canary_paths)

    def _path_allowed(self, path: str) -> bool:
        clean = os.path.normpath(path)
        clean_lower = clean.lower()
        sep = os.sep
        for root in self.allowed_file_roots:
            root_clean = os.path.normpath(root)
            if clean == root_clean or (clean_lower + sep).startswith(root_clean.lower() + sep):
                return True
        return False


def _sanitize_dns(value: str) -> str:
    value = value.strip()
    return value[:253] if len(value) > 253 else value
