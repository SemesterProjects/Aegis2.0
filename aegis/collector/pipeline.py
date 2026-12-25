"""Telemetry redaction, privacy filtering, normalization, and ring-buffer pipeline."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Protocol

from aegis.agent import redact_sensitive_arguments
from aegis.collector.types import (
    EventNormalizer,
    FileEvent,
    NetworkEvent,
    ProcessEvent,
    RawEvent,
    RegistryEvent,
)
from aegis.uem import Event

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


class RingBuffer(Protocol):
    def append(self, event: Event) -> None: ...


class Pipeline:
    """Normalizes and filters continuous telemetry events before buffering."""

    def __init__(
        self,
        normalizer: EventNormalizer,
        buffer: RingBuffer | None = None,
        allowed_file_roots: list[str] | None = None,
        canary_paths: list[str] | None = None,
    ) -> None:
        self.normalizer = normalizer
        self.buffer = buffer
        self.allowed_file_roots = (
            list(allowed_file_roots)
            if allowed_file_roots is not None
            else list(DEFAULT_ALLOWED_FILE_ROOTS)
        )
        self.canary_paths = list(canary_paths or [])

    def process(self, event: RawEvent) -> None:
        event.timestamp = datetime.now(timezone.utc)
        payload = event.payload

        if isinstance(payload, ProcessEvent):
            payload.command_line = redact_sensitive_arguments(payload.command_line)
        elif isinstance(payload, FileEvent):
            payload.path = os.path.normpath(payload.path)
            payload.is_canary = self._is_canary(payload.path)
            if not self._path_allowed(payload.path):
                return
            payload.sha256 = ""
        elif isinstance(payload, NetworkEvent):
            payload.dns_query = _sanitize_dns(payload.dns_query)
        elif isinstance(payload, RegistryEvent):
            payload.value_name = payload.value_name.strip()

        normalized = self.normalizer.normalize(event)
        if int(event.severity) >= 50:
            return
        if self.buffer is None:
            return
        self.buffer.append(normalized)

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
