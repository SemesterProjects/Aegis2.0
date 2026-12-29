"""Health tracking and resource usage controls for continuous monitoring."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

import psutil

from aegis.monitoring.scanners.base import utc_now_iso


class MonitorState(str, Enum):
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    DEGRADED = "DEGRADED"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"


@dataclass
class ResourceLimits:
    """Soft resource thresholds for the continuous monitoring agent."""

    max_memory_mb: float = 512.0
    max_cpu_percent: float = 50.0


@dataclass
class MonitorHealth:
    """Live health and resource telemetry for the continuous monitoring service."""

    state: MonitorState = MonitorState.STARTING
    started_at_utc: str = ""
    last_cycle_at_utc: str = ""
    cycles_completed: int = 0
    fast_cycles: int = 0
    slow_cycles: int = 0
    events_emitted: int = 0
    consecutive_failures: int = 0
    recoveries: int = 0
    last_error: str | None = None
    memory_rss_mb: float = 0.0
    cpu_percent: float = 0.0
    resource_warning: str | None = None

    def sample_resources(self, limits: ResourceLimits) -> None:
        try:
            proc = psutil.Process(os.getpid())
            rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)
            cpu_pct = proc.cpu_percent(interval=None)
            self.memory_rss_mb = round(rss_mb, 2)
            self.cpu_percent = round(cpu_pct, 2)
            warnings: list[str] = []
            if self.memory_rss_mb > limits.max_memory_mb:
                warnings.append(
                    f"RSS {self.memory_rss_mb:.1f}MB > {limits.max_memory_mb:.1f}MB"
                )
            if self.cpu_percent > limits.max_cpu_percent:
                warnings.append(
                    f"CPU {self.cpu_percent:.1f}% > {limits.max_cpu_percent:.1f}%"
                )
            self.resource_warning = "; ".join(warnings) if warnings else None
        except Exception:
            self.resource_warning = None

    def mark_cycle_success(self, *, is_slow: bool, events_count: int) -> None:
        if self.consecutive_failures > 0:
            self.recoveries += 1
        self.consecutive_failures = 0
        self.last_error = None
        self.state = MonitorState.RUNNING
        self.last_cycle_at_utc = utc_now_iso()
        self.cycles_completed += 1
        if is_slow:
            self.slow_cycles += 1
        else:
            self.fast_cycles += 1
        self.events_emitted += events_count

    def mark_cycle_failure(self, error: str) -> None:
        self.consecutive_failures += 1
        self.last_error = error
        self.state = MonitorState.DEGRADED
        self.last_cycle_at_utc = utc_now_iso()

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["state"] = self.state.value
        return payload
