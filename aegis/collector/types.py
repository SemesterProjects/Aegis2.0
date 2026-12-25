"""Continuous telemetry event types, collector protocol, and UEM normalizer."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Protocol

from aegis.uem import Event, EventCategory, Host, new_event


class Severity(IntEnum):
    BENIGN = 0
    LOW = 25
    MEDIUM = 50
    HIGH = 75
    CRITICAL = 100


@dataclass
class RawEvent:
    type: str
    severity: Severity
    payload: Any
    timestamp: datetime | None = None


@dataclass
class ProcessEvent:
    action: str = ""
    pid: int = 0
    ppid: int = 0
    name: str = ""
    path: str = ""
    command_line: str = ""
    user: str = ""
    sha256: str = ""
    injection_indicator: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileEvent:
    action: str = ""
    path: str = ""
    size_bytes: int = 0
    entropy_score: float = 0.0
    is_canary: bool = False
    write_velocity_events_per_sec: float = 0.0
    initiating_process_id: int = 0
    sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data.get("sha256"):
            data.pop("sha256", None)
        return data


@dataclass
class NetworkEvent:
    protocol: str = ""
    direction: str = ""
    state: str = ""
    local_ip: str = ""
    local_port: int = 0
    remote_ip: str = ""
    remote_port: int = 0
    dns_query: str = ""
    process_id: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data.get("dns_query"):
            data.pop("dns_query", None)
        return data


@dataclass
class RegistryEvent:
    action: str = ""
    key_path: str = ""
    value_name: str = ""
    data_type: str = ""
    process_id: int = 0
    persistence: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuthEvent:
    action: str = ""
    username: str = ""
    domain: str = ""
    logon_id: str = ""
    source_ip: str = ""
    process_id: int = 0
    privilege_change: bool = False
    token_manipulation: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data.get("source_ip"):
            data.pop("source_ip", None)
        if not data.get("process_id"):
            data.pop("process_id", None)
        return data


class Collector(Protocol):
    def name(self) -> str: ...

    def start(self, stop_event: threading.Event, emit: Callable[[RawEvent], None]) -> None: ...

    def stop(self) -> None: ...


@dataclass
class EventNormalizer:
    agent_id: str
    tenant_id: str
    host: Host

    def normalize(self, event: RawEvent) -> Event:
        ts = event.timestamp or datetime.now(timezone.utc)
        ts_str = ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        data = (
            event.payload.to_dict()
            if hasattr(event.payload, "to_dict")
            else event.payload
        )
        payload = {
            "timestamp": ts_str,
            "severity": int(event.severity),
            "data": data,
        }
        result = new_event(
            self.agent_id,
            self.tenant_id,
            event.type,
            EventCategory.CONTINUOUS_TELEMETRY,
            self.host,
            payload,
        )
        result.severity_score = int(event.severity)
        return result
