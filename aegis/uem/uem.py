"""Universal Event Model (UEM) v1.0 event types and validation."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_URL = "https://aegis.ai/schemas/uem/v1.0.json"


class ValidationError(ValueError):
    """Raised when a UEM event fails schema validation."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("; ".join(problems))


class OSType(str, Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"


class Architecture(str, Enum):
    X64 = "x64"
    ARM64 = "arm64"


class EventCategory(str, Enum):
    BASELINE_INVENTORY = "BASELINE_INVENTORY"
    CONTINUOUS_TELEMETRY = "CONTINUOUS_TELEMETRY"


def _parse_timestamp(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _format_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Host:
    hostname: str
    ip_address: str = ""
    os_type: OSType | str = OSType.WINDOWS
    os_version: str = ""
    architecture: Architecture | str = Architecture.X64

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "os_type": self.os_type.value if isinstance(self.os_type, Enum) else self.os_type,
            "os_version": self.os_version,
            "architecture": (
                self.architecture.value if isinstance(self.architecture, Enum) else self.architecture
            ),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Host:
        os_raw = data.get("os_type", "")
        arch_raw = data.get("architecture", "")
        try:
            os_val: OSType | str = OSType(os_raw)
        except ValueError:
            os_val = os_raw
        try:
            arch_val: Architecture | str = Architecture(arch_raw)
        except ValueError:
            arch_val = arch_raw
        return cls(
            hostname=data.get("hostname", ""),
            ip_address=data.get("ip_address", ""),
            os_type=os_val,
            os_version=data.get("os_version", ""),
            architecture=arch_val,
        )


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return _format_timestamp(obj)
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


@dataclass
class Event:
    schema: str = ""
    event_id: str = ""
    timestamp_utc: datetime | None = None
    agent_id: str = ""
    tenant_id: str = ""
    host: Host | None = None
    event_type: str = ""
    event_category: EventCategory | str = ""
    severity_score: int = 0
    payload: bytes | str | dict[str, Any] | list[Any] | None = None

    def payload_bytes(self) -> bytes:
        if self.payload is None:
            return b""
        if isinstance(self.payload, bytes):
            return self.payload
        if isinstance(self.payload, str):
            return self.payload.encode("utf-8")
        return json.dumps(self.payload, default=_json_default).encode("utf-8")

    def payload_dict(self) -> Any:
        raw = self.payload_bytes()
        if not raw:
            raise ValueError("payload is empty")
        return json.loads(raw.decode("utf-8"))

    def validate(self) -> None:
        problems: list[str] = []
        if self.schema != SCHEMA_URL:
            problems.append("invalid $schema")
        try:
            uuid.UUID(self.event_id)
        except (ValueError, TypeError, AttributeError):
            problems.append("invalid event_id")
        if self.timestamp_utc is None:
            problems.append("timestamp_utc is required")
        if not self.agent_id:
            problems.append("agent_id is required")
        if not self.tenant_id:
            problems.append("tenant_id is required")
        if self.host is None or not self.host.hostname:
            problems.append("host.hostname is required")
        if self.host is None or self.host.os_type not in (
            OSType.WINDOWS,
            OSType.LINUX,
            OSType.MACOS,
        ):
            problems.append("invalid host.os_type")
        if self.host is None or self.host.architecture not in (
            Architecture.X64,
            Architecture.ARM64,
        ):
            problems.append("invalid host.architecture")
        if not self.event_type:
            problems.append("event_type is required")
        if self.event_category not in (
            EventCategory.BASELINE_INVENTORY,
            EventCategory.CONTINUOUS_TELEMETRY,
        ):
            problems.append("invalid event_category")
        if self.severity_score < 0 or self.severity_score > 100:
            problems.append("severity_score must be between 0 and 100")

        raw = self.payload_bytes()
        if not raw:
            problems.append("payload is required")
        else:
            try:
                json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                problems.append("payload must be valid JSON")

        if problems:
            raise ValidationError(problems)

    def to_dict(self) -> dict[str, Any]:
        payload_obj = self.payload_dict() if self.payload is not None else None
        return {
            "$schema": self.schema,
            "event_id": self.event_id,
            "timestamp_utc": _format_timestamp(self.timestamp_utc) if self.timestamp_utc else "",
            "agent_id": self.agent_id,
            "tenant_id": self.tenant_id,
            "host": self.host.to_dict() if self.host else {},
            "event_type": self.event_type,
            "event_category": (
                self.event_category.value
                if isinstance(self.event_category, Enum)
                else self.event_category
            ),
            "severity_score": self.severity_score,
            "payload": payload_obj,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=_json_default)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Event:
        cat_raw = data.get("event_category", "")
        try:
            cat_val: EventCategory | str = EventCategory(cat_raw)
        except ValueError:
            cat_val = cat_raw
        ts_raw = data.get("timestamp_utc")
        ts = _parse_timestamp(ts_raw) if ts_raw else None
        host_data = data.get("host")
        host = Host.from_dict(host_data) if isinstance(host_data, dict) else None
        payload = data.get("payload")
        raw_payload = (
            json.dumps(payload, default=_json_default).encode("utf-8")
            if payload is not None
            else b""
        )
        return cls(
            schema=data.get("$schema", ""),
            event_id=data.get("event_id", ""),
            timestamp_utc=ts,
            agent_id=data.get("agent_id", ""),
            tenant_id=data.get("tenant_id", ""),
            host=host,
            event_type=data.get("event_type", ""),
            event_category=cat_val,
            severity_score=int(data.get("severity_score", 0)),
            payload=raw_payload,
        )

    @classmethod
    def from_json(cls, data: str | bytes) -> Event:
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        return cls.from_dict(json.loads(data))


def new_event(
    agent_id: str,
    tenant_id: str,
    event_type: str,
    category: EventCategory,
    host: Host,
    payload: Any,
) -> Event:
    """Create and validate a new UEM v1.0 event."""
    if isinstance(payload, bytes):
        raw_payload = payload
    elif isinstance(payload, str):
        raw_payload = payload.encode("utf-8")
    else:
        try:
            raw_payload = json.dumps(payload, default=_json_default).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"marshal UEM payload: {exc}") from exc

    event = Event(
        schema=SCHEMA_URL,
        event_id=str(uuid.uuid4()),
        timestamp_utc=datetime.now(timezone.utc),
        agent_id=agent_id,
        tenant_id=tenant_id,
        host=host,
        event_type=event_type,
        event_category=category,
        severity_score=0,
        payload=raw_payload,
    )
    event.validate()
    return event
