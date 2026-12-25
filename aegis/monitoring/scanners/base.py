"""OS-independent base interfaces and result models for AEGIS scanners."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol

from aegis.scanner.scanner import PermissionDeniedError, Status

# Re-export existing Phase 1/2 types so we reuse the existing codebase cleanly.
ScanStatus = Status
__all__ = [
    "BaseScanner",
    "PermissionDeniedError",
    "ScanResult",
    "ScanStatus",
    "Status",
    "utc_now_iso",
]


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class ScanResult:
    """Structured output returned by every AEGIS scanner.

    Separates collection metadata (status, timestamps, duration, warnings/errors)
    from the actual inventory payload (`data`), so the Scanner Manager and UEM
    normalizer can handle every scanner uniformly.
    """

    scanner_name: str
    source_os: str
    status: ScanStatus
    started_at: str
    completed_at: str
    duration_ms: float
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    reason_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["status"] = (
            self.status.value if isinstance(self.status, Enum) else str(self.status)
        )
        return payload


class BaseScanner(Protocol):
    """Common contract every OS-independent scanner implements."""

    name: str
    source_os: str

    def scan(self) -> ScanResult: ...
