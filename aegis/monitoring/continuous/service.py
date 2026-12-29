"""24/7 Continuous Endpoint Monitoring Service with tiered polling and graceful shutdown."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from aegis.engine.engine import DualPathEngine
from aegis.engine.fastpath import FastPath
from aegis.engine.hitl import HITLCoordinator
from aegis.engine.rules import RuleStore
from aegis.monitoring.continuous.buffer import BufferedStoreWriter
from aegis.monitoring.continuous.detector import ChangeDetector
from aegis.monitoring.continuous.health import MonitorHealth, MonitorState, ResourceLimits
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import utc_now_iso
from aegis.monitoring.scanners.manager import ScannerManager
from aegis.monitoring.storage.interface import MonitoringStore
from aegis.monitoring.uem.normalizer import UEMNormalizer
from aegis.uem import Event as LegacyUEMEvent

logger = get_logger("continuous.service")

DEFAULT_FAST_SCANNERS = [
    "process_scanner",
    "network_scanner",
    "file_system_scanner",
    "event_log_scanner",
]

DEFAULT_SLOW_SCANNERS = [
    "system_info_scanner",
    "user_account_scanner",
    "services_scanner",
    "startup_scanner",
    "firewall_scanner",
    "security_config_scanner",
    "scheduled_tasks_scanner",
    "installed_software_scanner",
]


@dataclass
class ContinuousMonitorConfig:
    fast_interval_seconds: float = 15.0
    slow_interval_seconds: float = 120.0
    max_cycles: int | None = None
    max_consecutive_failures_backoff: float = 30.0
    retention_max_runs: int | None = 50
    health_file: str | None = None
    fast_scanners: list[str] = field(default_factory=lambda: list(DEFAULT_FAST_SCANNERS))
    slow_scanners: list[str] = field(default_factory=lambda: list(DEFAULT_SLOW_SCANNERS))
    resource_limits: ResourceLimits = field(default_factory=ResourceLimits)


class ContinuousMonitorService:
    """Runs periodic tiered scans, detects changes, buffers to SQLite, and recovers cleanly."""

    def __init__(
        self,
        manager: ScannerManager,
        store: MonitoringStore,
        config: ContinuousMonitorConfig | None = None,
        *,
        normalizer: UEMNormalizer | None = None,
        detector: ChangeDetector | None = None,
        engine: DualPathEngine | None = None,
        hitl: HITLCoordinator | None = None,
    ) -> None:
        self.manager = manager
        self.store = store
        self.config = config or ContinuousMonitorConfig()
        self.normalizer = normalizer or UEMNormalizer()
        self.detector = detector or ChangeDetector()
        self.engine = engine or DualPathEngine(FastPath(RuleStore()))
        self.hitl = hitl
        self.writer = BufferedStoreWriter(store)
        self.health = MonitorHealth()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_slow_monotonic = 0.0
        self._shutdown_lock = threading.Lock()
        self._shutdown_done = False

    def _active_scanners(self, requested: list[str]) -> list[str]:
        available = set(self.manager.list_scanners())
        return [name for name in requested if name in available]

    def run_cycle(self, *, force_slow: bool = False) -> int:
        """Execute one monitoring cycle (fast tier + slow tier when due).

        Returns the number of monitoring events emitted in this cycle.
        """
        now_mono = time.monotonic()
        run_slow = force_slow or (
            self._last_slow_monotonic == 0.0
            or (now_mono - self._last_slow_monotonic) >= self.config.slow_interval_seconds
        )

        targets = self._active_scanners(self.config.fast_scanners)
        if run_slow:
            slow_targets = self._active_scanners(self.config.slow_scanners)
            targets = list(dict.fromkeys([*targets, *slow_targets]))

        if not targets:
            targets = self.manager.list_scanners()

        try:
            report = self.manager.run_selected(targets)
            bundle = self.normalizer.normalize_report(report)
            change_events = []
            for snap in bundle.snapshots:
                change_events.extend(self.detector.detect(snap, run_id=report.run_id))
            bundle.events.extend(change_events)
            for evt in change_events:
                bundle.canonical_events.append(
                    evt.to_canonical_envelope(
                        agent_id=self.normalizer.agent_id,
                        tenant_id=self.normalizer.tenant_id,
                        hostname=bundle.hostname,
                    )
                )

            # Route canonical telemetry events through DualPathEngine / HITL
            for can_evt in bundle.canonical_events:
                if can_evt.event_category.value == "CONTINUOUS_TELEMETRY":
                    legacy_evt = LegacyUEMEvent.from_dict(can_evt.to_prd_dict())
                    if self.hitl is not None:
                        self.hitl.process_event(
                            legacy_evt,
                            run_id=report.run_id,
                            evidence_ref=can_evt.event_id,
                        )
                    else:
                        self.engine.process(legacy_evt)

            self.writer.submit(bundle, report=report)

            if self.config.retention_max_runs and self.config.retention_max_runs > 0:
                try:
                    self.store.enforce_max_runs(self.config.retention_max_runs)
                except Exception as exc:
                    logger.warning("Retention cleanup skipped: %s", exc)

            if run_slow:
                self._last_slow_monotonic = now_mono

            self.health.mark_cycle_success(
                is_slow=run_slow,
                events_count=len(bundle.events),
            )
            self.health.sample_resources(self.config.resource_limits)
            self._write_health_file()
            return len(bundle.events)
        except Exception as exc:
            logger.error("Monitoring cycle failed (will recover): %s", exc)
            self.health.mark_cycle_failure(str(exc))
            self.health.sample_resources(self.config.resource_limits)
            self._write_health_file()
            return 0

    def _write_health_file(self) -> None:
        if not self.config.health_file:
            return
        target = Path(self.config.health_file)
        tmp_path = target.with_suffix(target.suffix + ".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path.write_text(
                json.dumps(self.health.to_dict(), indent=2),
                encoding="utf-8",
            )
            os.replace(tmp_path, target)
        except OSError as exc:
            logger.warning("Unable to write health file: %s", exc)
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        """Run monitoring cycles until stop_event is set or max_cycles is reached."""
        if stop_event is not None:
            self._stop_event = stop_event
        self.health.state = MonitorState.RUNNING
        self.health.started_at_utc = utc_now_iso()
        logger.info(
            "Continuous monitoring started (fast=%.1fs, slow=%.1fs)",
            self.config.fast_interval_seconds,
            self.config.slow_interval_seconds,
        )

        cycles = 0
        while not self._stop_event.is_set():
            self.run_cycle(force_slow=(cycles == 0))
            cycles += 1
            if self.config.max_cycles is not None and cycles >= self.config.max_cycles:
                break

            wait_seconds = self.config.fast_interval_seconds
            if self.health.consecutive_failures > 0:
                wait_seconds = min(
                    self.config.max_consecutive_failures_backoff,
                    max(1.0, wait_seconds * self.health.consecutive_failures),
                )
            if self._stop_event.wait(wait_seconds):
                break

        self.shutdown()

    def start_background(self) -> None:
        """Start continuous monitoring on a background thread."""
        with self._shutdown_lock:
            self._shutdown_done = False
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self.run_forever,
            daemon=True,
            name="aegis-continuous-monitor",
        )
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        """Signal graceful shutdown and wait for the background thread to flush."""
        with self._shutdown_lock:
            if self._shutdown_done:
                return
        self.health.state = MonitorState.STOPPING
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        self.shutdown()

    def shutdown(self) -> None:
        """Flush any buffered bundles and mark the service STOPPED (idempotent)."""
        with self._shutdown_lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True
        self.health.state = MonitorState.STOPPING
        self.writer.flush()
        self.health.state = MonitorState.STOPPED
        self._write_health_file()
        logger.info(
            "Continuous monitoring stopped (cycles=%d, events=%d, pending=%d)",
            self.health.cycles_completed,
            self.health.events_emitted,
            self.writer.pending_count(),
        )
