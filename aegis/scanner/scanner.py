"""Baseline scanner framework, status types, and runner."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol

from aegis.uem import Event, Host


class Status(str, Enum):
    OK = "OK"
    PARTIAL = "PARTIAL"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    UNAVAILABLE = "UNAVAILABLE"


class PermissionDeniedError(PermissionError):
    """Raised when a scanner operation lacks required privileges."""

    def __init__(self, operation: str, err: Exception | str) -> None:
        self.operation = operation
        self.err = err
        super().__init__(f"permission denied for {operation}: {err}")


class Scanner(Protocol):
    def name(self) -> str: ...

    def event_type(self) -> str: ...

    def scan(self, host: Host) -> Event: ...


@dataclass
class BasePayload:
    status: Status
    scanner: str
    collected_at: datetime
    reason: str = ""
    reason_code: str = ""


def build_payload(
    scanner_name: str,
    status: Status,
    payload: Any,
    reason_code: str = "",
    reason: str = "",
) -> dict[str, Any]:
    """Assemble a normalized scanner event payload dictionary."""
    if not isinstance(payload, dict):
        raise ValueError("scanner payload must be a dict")
    base: dict[str, Any] = {
        "status": status.value if isinstance(status, Enum) else status,
        "scanner": scanner_name,
        "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if reason_code:
        base["reason_code"] = reason_code
    if reason:
        base["reason"] = reason
    for key, value in payload.items():
        base[key] = value
    return base


class Runner:
    """Executes a suite of baseline scanners and collects validated UEM events."""

    def __init__(
        self,
        agent_id: str,
        tenant_id: str,
        host: Host,
        *scanners: Scanner,
    ) -> None:
        self.agent_id = agent_id
        self.tenant_id = tenant_id
        self.host = host
        self.scanners = list(scanners)

    def run(self) -> tuple[list[Event], list[Exception]]:
        events: list[Event] = []
        failures: list[Exception] = []
        for scan in self.scanners:
            if hasattr(scan, "agent_id") and hasattr(scan, "tenant_id"):
                scan.agent_id = self.agent_id
                scan.tenant_id = self.tenant_id
            try:
                event = scan.scan(self.host)
            except Exception as exc:
                failures.append(RuntimeError(f"{scan.name()}: {exc}"))
                continue
            try:
                event.validate()
            except Exception as exc:
                failures.append(RuntimeError(f"{scan.name()}: invalid UEM event: {exc}"))
                continue
            events.append(event)
        return events, failures
