"""OS-independent Universal Event Model (UEM) schemas for snapshots and events."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import utc_now_iso
from aegis.monitoring.uem.canonical import (
    SCHEMA_URL,
    CanonicalEventCategory,
    CanonicalHost,
    CanonicalUEMEnvelope,
    UEMValidationError,
    build_local_host,
)
from aegis.uem import Event as LegacyUEMEvent
from aegis.uem import EventCategory, Host, new_event

logger = get_logger("uem.schema")


class RecordKind(str, Enum):
    INVENTORY_SNAPSHOT = "INVENTORY_SNAPSHOT"
    MONITORING_EVENT = "MONITORING_EVENT"


@dataclass
class InventorySnapshot:
    """Point-in-time system inventory snapshot produced by a baseline scanner."""

    snapshot_type: str
    source_os: str
    source_module: str
    status: str
    data: dict[str, Any] = field(default_factory=dict)
    snapshot_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    run_id: str = ""
    hostname: str = ""
    timestamp: str = field(default_factory=utc_now_iso)
    duration_ms: float = 0.0
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    reason_code: str | None = None
    schema_version: str = "1.0"
    record_kind: str = RecordKind.INVENTORY_SNAPSHOT.value

    def validate(self) -> None:
        problems: list[str] = []
        try:
            uuid.UUID(self.snapshot_id)
        except (ValueError, TypeError):
            problems.append("invalid snapshot_id")
        if not self.snapshot_type:
            problems.append("snapshot_type is required")
        if not self.source_os:
            problems.append("source_os is required")
        if not self.source_module:
            problems.append("source_module is required")
        if not self.timestamp:
            problems.append("timestamp is required")
        else:
            try:
                datetime.fromisoformat(self.timestamp)
            except ValueError:
                problems.append("invalid timestamp")
        if not self.status:
            problems.append("status is required")
        if self.schema_version != "1.0":
            problems.append(f"unsupported schema_version: {self.schema_version!r}")
        if not isinstance(self.data, dict):
            problems.append("data must be a dict")
        if problems:
            msg = "; ".join(problems)
            logger.warning("InventorySnapshot validation failed: %s", msg)
            raise UEMValidationError(msg)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    def to_canonical_envelope(
        self,
        *,
        agent_id: str = "aegis-local-agent",
        tenant_id: str = "local-tenant",
        host: CanonicalHost | None = None,
    ) -> CanonicalUEMEnvelope:
        """Convert this validated InventorySnapshot into a canonical PRD UEM v1.0 envelope."""
        self.validate()
        resolved_host = host or build_local_host(
            hostname=self.hostname,
            os_type=self.source_os,
        )
        severity = 25 if self.status in ("PARTIAL", "PERMISSION_DENIED") else (50 if self.status == "UNAVAILABLE" else 0)
        payload = {
            "record_kind": self.record_kind,
            "snapshot_id": self.snapshot_id,
            "run_id": self.run_id,
            "source_module": self.source_module,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "warnings": list(self.warnings),
            "error": self.error,
            "reason_code": self.reason_code,
            "data": dict(self.data),
        }
        return CanonicalUEMEnvelope.from_prd_dict(
            {
                "$schema": SCHEMA_URL,
                "event_id": self.snapshot_id,
                "timestamp_utc": self.timestamp,
                "agent_id": agent_id,
                "tenant_id": tenant_id,
                "host": resolved_host.model_dump(mode="json"),
                "event_type": self.snapshot_type,
                "event_category": CanonicalEventCategory.BASELINE_INVENTORY.value,
                "severity_score": severity,
                "payload": payload,
            }
        )

    def to_uem_event(self, agent_id: str, tenant_id: str, host: Host) -> LegacyUEMEvent:
        """Bridge this snapshot to the existing Phase 1 aegis.uem.Event envelope."""
        payload = {
            "snapshot_id": self.snapshot_id,
            "run_id": self.run_id,
            "source_module": self.source_module,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "warnings": self.warnings,
            "error": self.error,
            "reason_code": self.reason_code,
            "data": self.data,
        }
        return new_event(
            agent_id,
            tenant_id,
            self.snapshot_type,
            EventCategory.BASELINE_INVENTORY,
            host,
            payload,
        )


@dataclass
class MonitoringEvent:
    """Discrete normalized monitoring event (distinct from static inventory snapshots)."""

    event_type: str
    source_os: str
    source_module: str
    data: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_now_iso)
    severity_score: int = 0
    run_id: str = ""
    schema_version: str = "1.0"
    record_kind: str = RecordKind.MONITORING_EVENT.value

    def validate(self) -> None:
        problems: list[str] = []
        try:
            uuid.UUID(self.event_id)
        except (ValueError, TypeError):
            problems.append("invalid event_id")
        if not self.event_type:
            problems.append("event_type is required")
        if not self.source_os:
            problems.append("source_os is required")
        if not self.source_module:
            problems.append("source_module is required")
        if not self.timestamp:
            problems.append("timestamp is required")
        else:
            try:
                datetime.fromisoformat(self.timestamp)
            except ValueError:
                problems.append("invalid timestamp")
        if self.severity_score < 0 or self.severity_score > 100:
            problems.append("severity_score must be between 0 and 100")
        if self.schema_version != "1.0":
            problems.append(f"unsupported schema_version: {self.schema_version!r}")
        if not isinstance(self.data, dict):
            problems.append("data must be a dict")
        if problems:
            msg = "; ".join(problems)
            logger.warning("MonitoringEvent validation failed: %s", msg)
            raise UEMValidationError(msg)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    def to_canonical_envelope(
        self,
        *,
        agent_id: str = "aegis-local-agent",
        tenant_id: str = "local-tenant",
        host: CanonicalHost | None = None,
        hostname: str = "",
    ) -> CanonicalUEMEnvelope:
        """Convert this validated MonitoringEvent into a canonical PRD UEM v1.0 envelope."""
        self.validate()
        resolved_host = host or build_local_host(
            hostname=hostname or str(self.data.get("hostname") or ""),
            os_type=self.source_os,
        )
        payload = {
            "record_kind": self.record_kind,
            "run_id": self.run_id,
            "source_module": self.source_module,
            "data": dict(self.data),
        }
        return CanonicalUEMEnvelope.from_prd_dict(
            {
                "$schema": SCHEMA_URL,
                "event_id": self.event_id,
                "timestamp_utc": self.timestamp,
                "agent_id": agent_id,
                "tenant_id": tenant_id,
                "host": resolved_host.model_dump(mode="json"),
                "event_type": self.event_type,
                "event_category": CanonicalEventCategory.CONTINUOUS_TELEMETRY.value,
                "severity_score": self.severity_score,
                "payload": payload,
            }
        )


@dataclass
class NormalizedBundle:
    """Combined UEM output of a ScannerManager run."""

    run_id: str
    source_os: str
    hostname: str
    timestamp: str
    snapshots: list[InventorySnapshot] = field(default_factory=list)
    events: list[MonitoringEvent] = field(default_factory=list)
    canonical_events: list[CanonicalUEMEnvelope] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source_os": self.source_os,
            "hostname": self.hostname,
            "timestamp": self.timestamp,
            "snapshots": [s.to_dict() for s in self.snapshots],
            "events": [e.to_dict() for e in self.events],
            "canonical_events": [c.to_prd_dict() for c in self.canonical_events],
        }
