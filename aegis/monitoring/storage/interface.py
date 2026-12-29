"""OS-independent storage interface for normalized monitoring data."""

from __future__ import annotations

from typing import Any, Protocol

from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.uem.schema import (
    InventorySnapshot,
    MonitoringEvent,
    NormalizedBundle,
)


class MonitoringStore(Protocol):
    """Abstract persistence contract for AEGIS monitoring snapshots and events."""

    def save_bundle(self, bundle: NormalizedBundle, report: ScanRunReport | None = None) -> None: ...

    def get_snapshots(
        self,
        *,
        run_id: str | None = None,
        snapshot_type: str | None = None,
        limit: int = 100,
    ) -> list[InventorySnapshot]: ...

    def get_events(
        self,
        *,
        event_type: str | None = None,
        min_severity: int = 0,
        limit: int = 100,
    ) -> list[MonitoringEvent]: ...

    def verify_integrity(self) -> tuple[bool, str]: ...

    def enforce_max_runs(self, max_runs: int) -> int: ...

    def stats(self) -> dict[str, Any]: ...

    def close(self) -> None: ...
