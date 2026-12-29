"""Unit and integration tests for Continuous Monitoring Service."""

from __future__ import annotations

import time
from pathlib import Path

from aegis.monitoring.continuous import (
    BufferedStoreWriter,
    ChangeDetector,
    ContinuousMonitorConfig,
    ContinuousMonitorService,
    MonitorHealth,
    MonitorState,
    ResourceLimits,
)
from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScannerManager
from aegis.monitoring.storage import open_monitoring_store
from aegis.monitoring.uem.schema import InventorySnapshot, NormalizedBundle


def _snap(stype: str, data: dict) -> InventorySnapshot:
    return InventorySnapshot(
        snapshot_type=stype,
        source_os="windows",
        source_module="test",
        status="OK",
        data=data,
        run_id="r1",
    )


def test_change_detector_covers_all_11_categories() -> None:
    det = ChangeDetector()

    # 1. Processes
    assert det.detect(_snap("PROCESS_INVENTORY", {"processes": [{"pid": 1, "name": "a.exe"}]})) == []
    proc_evts = det.detect(_snap("PROCESS_INVENTORY", {"processes": [{"pid": 2, "name": "b.exe"}]}))
    assert {e.event_type for e in proc_evts} == {"PROCESS_CREATED", "PROCESS_TERMINATED"}

    # 2. Users & privileges
    det.detect(_snap("USER_ACCOUNT_INVENTORY", {"accounts": [{"username": "alice", "is_admin": False, "enabled": True}]}))
    user_evts = det.detect(_snap("USER_ACCOUNT_INVENTORY", {"accounts": [{"username": "alice", "is_admin": True, "enabled": True}, {"username": "bob", "is_admin": False}]}))
    assert {e.event_type for e in user_evts} == {"USER_PRIVILEGE_CHANGED", "USER_ACCOUNT_ADDED"}

    # 3. Services
    det.detect(_snap("SERVICES_INVENTORY", {"services": [{"name": "S1", "status": "running", "start_type": "auto"}]}))
    svc_evts = det.detect(_snap("SERVICES_INVENTORY", {"services": [{"name": "S1", "status": "stopped", "start_type": "auto"}, {"name": "S2"}]}))
    assert {e.event_type for e in svc_evts} == {"SERVICE_MODIFIED", "SERVICE_INSTALLED"}

    # 4. Startup
    det.detect(_snap("STARTUP_INVENTORY", {"entries": []}))
    st_evts = det.detect(_snap("STARTUP_INVENTORY", {"entries": [{"name": "Evil", "location": "HKCU", "command": "evil.exe"}]}))
    assert [e.event_type for e in st_evts] == ["STARTUP_ENTRY_ADDED"]

    # 5. Network
    det.detect(_snap("NETWORK_POSTURE", {"listening_ports": []}))
    net_evts = det.detect(_snap("NETWORK_POSTURE", {"listening_ports": [{"protocol": "TCP", "local_address": "0.0.0.0", "local_port": 4444}]}))
    assert [e.event_type for e in net_evts] == ["LISTENING_PORT_OPENED"]

    # 6. Firewall
    det.detect(_snap("FIREWALL_POSTURE", {"profiles": [{"name": "Public", "enabled": True}], "rules": []}))
    fw_evts = det.detect(_snap("FIREWALL_POSTURE", {"profiles": [{"name": "Public", "enabled": False}], "rules": [{"name": "r1", "is_overly_broad": True}]}))
    assert {e.event_type for e in fw_evts} == {"FIREWALL_PROFILE_CHANGED", "FIREWALL_RULE_ADDED"}

    # 7. Security Config
    det.detect(_snap("SECURITY_POSTURE", {"defender": {"realtime_protection": True}, "uac": {"level": "ALWAYS_NOTIFY"}}))
    sec_evts = det.detect(_snap("SECURITY_POSTURE", {"defender": {"realtime_protection": False}, "uac": {"level": "NEVER_NOTIFY"}}))
    assert len(sec_evts) == 2
    assert all(e.event_type == "SECURITY_CONFIG_CHANGED" for e in sec_evts)

    # 8. File System
    det.detect(_snap("FILE_SYSTEM_INVENTORY", {"files": [{"path": r"C:\Windows\Temp\a.exe", "modified_at_utc": "t1", "sha256": "1"}]}))
    fs_evts = det.detect(_snap("FILE_SYSTEM_INVENTORY", {"files": [{"path": r"C:\Windows\Temp\a.exe", "modified_at_utc": "t2", "sha256": "2", "is_executable_or_script": True}]}))
    assert [e.event_type for e in fs_evts] == ["FILE_MODIFIED"]

    # 9. Scheduled Tasks
    det.detect(_snap("SCHEDULED_TASKS_INVENTORY", {"tasks": []}))
    task_evts = det.detect(_snap("SCHEDULED_TASKS_INVENTORY", {"tasks": [{"path": "\\", "name": "T1", "unusual_location": True}]}))
    assert [e.event_type for e in task_evts] == ["SCHEDULED_TASK_ADDED"]

    # 10. Event Logs
    det.detect(_snap("EVENT_LOG_INVENTORY", {"events": []}))
    el_evts = det.detect(_snap("EVENT_LOG_INVENTORY", {"events": [{"log_name": "System", "event_id": 7045, "timestamp_utc": "t1", "message": "new svc"}]}))
    assert [e.event_type for e in el_evts] == ["EVENT_LOG_OBSERVED"]

    # 11. Installed Software
    det.detect(_snap("INSTALLED_SOFTWARE_INVENTORY", {"applications": []}))
    sw_evts = det.detect(_snap("INSTALLED_SOFTWARE_INVENTORY", {"applications": [{"name": "Tool", "version": "1.0", "registry_key": "k1"}]}))
    assert [e.event_type for e in sw_evts] == ["SOFTWARE_INSTALLED"]


def test_buffered_writer_retries_and_recovers(tmp_path: Path) -> None:
    class FlakyStore:
        def __init__(self) -> None:
            self.attempts = 0
            self.saved: list[str] = []

        def save_bundle(self, bundle: NormalizedBundle, report=None) -> None:
            self.attempts += 1
            if self.attempts < 3:
                raise RuntimeError("database is locked")
            self.saved.append(bundle.run_id)

        def get_snapshots(self, **_): return []
        def get_events(self, **_): return []
        def verify_integrity(self): return True, "ok"
        def enforce_max_runs(self, _): return 0
        def stats(self): return {}
        def close(self): return None

    store = FlakyStore()
    writer = BufferedStoreWriter(store, retry_attempts=3, retry_backoff_seconds=0.01)
    bundle = NormalizedBundle(
        run_id="run-buf",
        source_os="windows",
        hostname="H",
        timestamp=utc_now_iso(),
    )
    assert writer.submit(bundle) is True
    assert store.saved == ["run-buf"]
    assert writer.persisted_count == 1
    assert writer.pending_count() == 0


def test_service_background_lifecycle_recovery_and_sqlite_integrity(tmp_path: Path) -> None:
    class DynamicProcessScanner:
        name = "process_scanner"
        source_os = "windows"

        def __init__(self) -> None:
            self.cycle = 0

        def scan(self) -> ScanResult:
            self.cycle += 1
            now = utc_now_iso()
            procs = [{"pid": 1, "name": "init.exe"}]
            if self.cycle >= 2:
                procs.append({"pid": 2, "name": "new_proc.exe"})
            return ScanResult(
                scanner_name=self.name,
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={"processes": procs, "hostname": "CONT-HOST"},
            )

    db_path = tmp_path / "continuous.db"
    health_path = tmp_path / "health.json"
    manager = ScannerManager([DynamicProcessScanner()])
    config = ContinuousMonitorConfig(
        fast_interval_seconds=0.05,
        slow_interval_seconds=0.05,
        max_cycles=2,
        health_file=str(health_path),
    )

    with open_monitoring_store(db_path) as store:
        service = ContinuousMonitorService(manager, store, config)
        service.run_forever()

        assert service.health.state == MonitorState.STOPPED
        assert service.health.cycles_completed == 2
        assert health_path.is_file()
        ok, _ = store.verify_integrity()
        assert ok is True
        events = store.get_events(event_type="PROCESS_CREATED")
        assert len(events) == 1
        assert events[0].data["name"] == "new_proc.exe"


def test_service_graceful_stop_and_health_resource_guard(tmp_path: Path) -> None:
    class StubScanner:
        name = "network_scanner"
        source_os = "windows"

        def scan(self) -> ScanResult:
            now = utc_now_iso()
            return ScanResult(
                scanner_name=self.name,
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={"listening_ports": []},
            )

    db_path = tmp_path / "bg.db"
    manager = ScannerManager([StubScanner()])
    config = ContinuousMonitorConfig(fast_interval_seconds=0.05, slow_interval_seconds=1.0)
    with open_monitoring_store(db_path) as store:
        service = ContinuousMonitorService(manager, store, config)
        service.start_background()
        time.sleep(0.15)
        service.stop(timeout=5.0)
        assert service.health.state == MonitorState.STOPPED
        assert service.health.cycles_completed >= 1

    health = MonitorHealth()
    health.sample_resources(ResourceLimits(max_memory_mb=0.001, max_cpu_percent=100.0))
    assert health.resource_warning is not None
