"""Automated tests for Windows background service, locking, reconnection, and logging."""

from __future__ import annotations

import json
import logging
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from aegis.monitoring.continuous import (
    BufferedStoreWriter,
    ContinuousMonitorConfig,
    ContinuousMonitorService,
    InstanceAlreadyRunningError,
    InstanceLock,
    MonitorState,
    ResourceLimits,
)
from aegis.monitoring.logging_config import configure_logging
from aegis.monitoring.platforms.windows.windows_service import (
    WindowsServiceSettings,
    run_service_body,
)
from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScannerManager
from aegis.monitoring.storage import open_monitoring_store
from aegis.monitoring.uem import UEMNormalizer


def _make_stub_manager() -> ScannerManager:
    class Stub:
        def __init__(self, name: str) -> None:
            self.name = name
            self.source_os = "windows"

        def scan(self) -> ScanResult:
            now = utc_now_iso()
            return ScanResult(
                scanner_name=self.name,
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={"processes": [{"pid": 1, "name": "ok.exe"}], "listening_ports": []},
            )

    return ScannerManager([Stub("process_scanner"), Stub("network_scanner")])


def test_instance_lock_prevents_duplicate_monitor(tmp_path: Path) -> None:
    lock_file = tmp_path / "monitor.lock"
    first = InstanceLock(lock_file)
    second = InstanceLock(lock_file)

    first.acquire()
    try:
        assert first.is_locked is True
        with pytest.raises(InstanceAlreadyRunningError):
            second.acquire()
    finally:
        first.release()

    assert first.is_locked is False
    # After release, a new instance can acquire cleanly
    second.acquire()
    second.release()


def test_sqlite_store_reconnects_after_closed_connection(tmp_path: Path) -> None:
    db_path = tmp_path / "reconnect.db"
    with open_monitoring_store(db_path) as store:
        # Force the underlying SQLite connection closed to simulate failure
        store._conn.close()

        manager = _make_stub_manager()
        report = manager.run_all()
        bundle = UEMNormalizer().normalize_report(report, hostname="REC-HOST")

        writer = BufferedStoreWriter(store, retry_attempts=3, retry_backoff_seconds=0.01)
        assert writer.submit(bundle, report=report) is True
        assert store.stats()["scan_runs"] == 1
        assert store._conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        ok, _ = store.verify_integrity()
        assert ok is True


def test_rotating_file_logging_creates_bounded_logs(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "aegis_test.log"
    logger = configure_logging(
        level=logging.INFO,
        log_file=log_path,
        max_bytes=1024,
        backup_count=2,
        console=False,
    )
    try:
        for i in range(60):
            logger.info("log-entry-%03d %s", i, "x" * 60)
        assert log_path.is_file()
        assert log_path.with_name(f"{log_path.name}.1").is_file()
    finally:
        for handler in list(logger.handlers):
            if isinstance(handler, RotatingFileHandler) and handler.baseFilename == str(log_path.resolve()):
                handler.close()
                logger.removeHandler(handler)


def test_run_service_body_lifecycle_and_duplicate_block(tmp_path: Path) -> None:
    settings = WindowsServiceSettings(
        data_dir=tmp_path,
        db_path=tmp_path / "svc.db",
        lock_path=tmp_path / "svc.lock",
        health_file=tmp_path / "health.json",
        log_file=tmp_path / "logs" / "svc.log",
        fast_interval_seconds=0.05,
        slow_interval_seconds=0.1,
    )

    stop_event = threading.Event()
    exit_code = run_service_body(
        settings,
        stop_event,
        manager_factory=_make_stub_manager,
        max_cycles=2,
    )
    assert exit_code == 0
    health = json.loads(settings.health_file.read_text(encoding="utf-8"))
    assert health["state"] == "STOPPED"
    assert health["cycles_completed"] == 2

    # Holding the lock externally must block a duplicate service start (exit 2)
    with InstanceLock(settings.lock_path):
        dup_code = run_service_body(
            settings,
            threading.Event(),
            manager_factory=_make_stub_manager,
            max_cycles=1,
        )
        assert dup_code == 2


def test_run_service_body_handles_unexpected_crash(tmp_path: Path) -> None:
    settings = WindowsServiceSettings(
        data_dir=tmp_path,
        db_path=tmp_path / "crash.db",
        lock_path=tmp_path / "crash.lock",
        health_file=tmp_path / "health.json",
        log_file=tmp_path / "logs" / "crash.log",
    )

    def boom():
        raise RuntimeError("simulated startup crash")

    code = run_service_body(
        settings,
        threading.Event(),
        manager_factory=boom,
    )
    assert code == 1
    assert settings.log_file.is_file()
    assert "simulated startup crash" in settings.log_file.read_text(encoding="utf-8")


def test_extended_multi_cycle_stability_and_shutdown_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "multi.db"
    health_path = tmp_path / "health.json"
    manager = _make_stub_manager()
    config = ContinuousMonitorConfig(
        fast_interval_seconds=0.02,
        slow_interval_seconds=0.05,
        max_cycles=5,
        health_file=str(health_path),
        resource_limits=ResourceLimits(max_memory_mb=2048.0, max_cpu_percent=100.0),
    )

    with open_monitoring_store(db_path) as store:
        svc = ContinuousMonitorService(manager, store, config)
        svc.run_forever()
        # Calling shutdown/stop again must be safe and idempotent
        svc.shutdown()
        svc.stop(timeout=1.0)
        assert svc.health.cycles_completed == 5
        assert svc.health.state == MonitorState.STOPPED
        assert store.stats()["scan_runs"] == 5
        ok, _ = store.verify_integrity()
        assert ok is True
        # Health file must be valid JSON written atomically
        parsed = json.loads(health_path.read_text(encoding="utf-8"))
        assert parsed["cycles_completed"] == 5
