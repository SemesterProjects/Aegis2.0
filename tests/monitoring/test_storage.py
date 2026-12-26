"""Unit and end-to-end tests for SQLiteMonitoringStore."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScannerManager, ScanRunReport
from aegis.monitoring.storage import open_monitoring_store
from aegis.monitoring.uem import UEMNormalizer


def _make_report(run_id: str, hostname: str = "AEGIS-PC") -> ScanRunReport:
    now = utc_now_iso()
    return ScanRunReport(
        run_id=run_id,
        source_os="windows",
        started_at=now,
        completed_at=now,
        duration_ms=15.0,
        overall_status="OK",
        summary={"total": 2, "ok": 2, "partial": 0, "permission_denied": 0, "unavailable": 0},
        results=[
            ScanResult(
                scanner_name="system_info_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=5.0,
                data={"hostname": hostname},
            ),
            ScanResult(
                scanner_name="network_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=10.0,
                data={"total_interfaces": 2},
            ),
        ],
    )


def test_sqlite_store_saves_retrieves_and_verifies_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "monitoring.db"
    report = _make_report("run-001")
    bundle = UEMNormalizer().normalize_report(report)

    with open_monitoring_store(db_path) as store:
        store.save_bundle(bundle, report=report)
        # Saving the exact same bundle again should deduplicate cleanly
        store.save_bundle(bundle, report=report)

        stats = store.stats()
        assert stats["scan_runs"] == 1
        assert stats["inventory_snapshots"] == 2
        assert stats["monitoring_events"] == 1
        assert stats["evidence_chain_entries"] == 3

        snaps = store.get_snapshots(snapshot_type="SYSTEM_POSTURE")
        assert len(snaps) == 1
        assert snaps[0].data["hostname"] == "AEGIS-PC"

        events = store.get_events(event_type="SCAN_RUN_COMPLETED")
        assert len(events) == 1

        ok, msg = store.verify_integrity()
        assert ok is True
        assert "3" in msg


def test_sqlite_store_detects_tampered_hash_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper.db"
    report = _make_report("run-001")
    bundle = UEMNormalizer().normalize_report(report)

    with open_monitoring_store(db_path) as store:
        store.save_bundle(bundle, report=report)

    # Simulate tampering directly on SQLite file
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE evidence_chain SET chain_hash = 'deadbeef' WHERE sequence = 1")
    conn.commit()
    conn.close()

    with open_monitoring_store(db_path) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Tampered chain_hash" in msg


def test_sqlite_store_retention_enforces_max_runs(tmp_path: Path) -> None:
    db_path = tmp_path / "retention.db"
    with open_monitoring_store(db_path) as store:
        for i in range(4):
            rep = _make_report(f"run-00{i}")
            # Ensure deterministic ordering across runs
            rep.started_at = f"2026-12-24T18:0{i}:00Z"
            bundle = UEMNormalizer().normalize_report(rep)
            store.save_bundle(bundle, report=rep)

        removed = store.enforce_max_runs(2)
        assert removed == 2
        assert store.stats()["scan_runs"] == 2
        assert store.stats()["inventory_snapshots"] == 4
        # Evidence chain remains intact and marks pruned records
        ok, _ = store.verify_integrity()
        assert ok is True

        with pytest.raises(ValueError):
            store.enforce_max_runs(0)


def test_sqlite_store_detects_payload_and_link_tampering(tmp_path: Path) -> None:
    report = _make_report("run-tamper")
    bundle = UEMNormalizer().normalize_report(report)

    # 1. Tampering snapshot data_json directly
    db_snap = tmp_path / "tamper_snap.db"
    with open_monitoring_store(db_snap) as store:
        store.save_bundle(bundle, report=report)
    conn = sqlite3.connect(db_snap)
    conn.execute("UPDATE inventory_snapshots SET data_json = '{\"hostname\":\"HACKED\"}' WHERE snapshot_type = 'SYSTEM_POSTURE'")
    conn.commit()
    conn.close()
    with open_monitoring_store(db_snap) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Tampered INVENTORY_SNAPSHOT payload" in msg

    # 2. Tampering monitoring_events data_json directly
    db_evt = tmp_path / "tamper_evt.db"
    with open_monitoring_store(db_evt) as store:
        store.save_bundle(bundle, report=report)
    conn = sqlite3.connect(db_evt)
    conn.execute("UPDATE monitoring_events SET data_json = '{\"tampered\":true}'")
    conn.commit()
    conn.close()
    with open_monitoring_store(db_evt) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Tampered MONITORING_EVENT payload" in msg

    # 3. Tampering evidence_chain prev_hash
    db_prev = tmp_path / "tamper_prev.db"
    with open_monitoring_store(db_prev) as store:
        store.save_bundle(bundle, report=report)
    conn = sqlite3.connect(db_prev)
    conn.execute("UPDATE evidence_chain SET prev_hash = 'deadbeef' WHERE sequence = 2")
    conn.commit()
    conn.close()
    with open_monitoring_store(db_prev) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Broken prev_hash link" in msg

    # 4. Unauthorized deletion of a snapshot row (without retention)
    db_del = tmp_path / "tamper_del_snap.db"
    with open_monitoring_store(db_del) as store:
        store.save_bundle(bundle, report=report)
    conn = sqlite3.connect(db_del)
    conn.execute("DELETE FROM inventory_snapshots WHERE snapshot_type = 'SYSTEM_POSTURE'")
    conn.commit()
    conn.close()
    with open_monitoring_store(db_del) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Missing INVENTORY_SNAPSHOT record" in msg

    # 5. Unauthorized deletion of a middle evidence_chain row
    db_cdel = tmp_path / "tamper_del_chain.db"
    with open_monitoring_store(db_cdel) as store:
        store.save_bundle(bundle, report=report)
    conn = sqlite3.connect(db_cdel)
    conn.execute("DELETE FROM evidence_chain WHERE sequence = 2")
    conn.commit()
    conn.close()
    with open_monitoring_store(db_cdel) as store:
        ok, msg = store.verify_integrity()
        assert ok is False
        assert "Broken prev_hash link" in msg


def test_sqlite_store_transaction_rollback_and_foreign_keys(tmp_path: Path) -> None:
    db_path = tmp_path / "tx_fk.db"
    report = _make_report("run-tx")
    bundle = UEMNormalizer().normalize_report(report)
    # Inject unserializable object into second snapshot to trigger mid-TX failure
    bundle.snapshots[1].data = {"bad": object()}

    with open_monitoring_store(db_path) as store:
        with pytest.raises(TypeError):
            store.save_bundle(bundle, report=report)
        assert store.stats() == {
            "scan_runs": 0,
            "inventory_snapshots": 0,
            "monitoring_events": 0,
            "evidence_chain_entries": 0,
        }
        # Foreign-key enforcement is active on the connection
        fk_enabled = store._conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk_enabled == 1
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute(
                """
                INSERT INTO inventory_snapshots(
                    snapshot_id, run_id, snapshot_type, source_os, source_module,
                    hostname, timestamp_utc, status, duration_ms, warnings_json,
                    error, reason_code, data_json, created_at_utc
                ) VALUES ('s1', 'nonexistent-run', 'SYSTEM_POSTURE', 'windows', 'mod',
                          'host', '2026-01-01T00:00:00Z', 'OK', 1.0, '[]',
                          NULL, NULL, '{}', '2026-01-01T00:00:00Z')
                """
            )


def test_sqlite_store_prune_older_than_preserves_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "prune_age.db"
    old_report = _make_report("run-old")
    old_bundle = UEMNormalizer().normalize_report(old_report)
    for snap in old_bundle.snapshots:
        snap.timestamp = "2020-01-01T00:00:00Z"
    for evt in old_bundle.events:
        evt.timestamp = "2020-01-01T00:00:00Z"
    old_report.completed_at = "2020-01-01T00:00:00Z"

    new_report = _make_report("run-new")
    new_bundle = UEMNormalizer().normalize_report(new_report)

    with open_monitoring_store(db_path) as store:
        store.save_bundle(old_bundle, report=old_report)
        store.save_bundle(new_bundle, report=new_report)

        deleted = store.prune_older_than(30)
        assert deleted == 3  # 2 old snapshots + 1 old event
        assert store.stats()["scan_runs"] == 1
        assert store.stats()["inventory_snapshots"] == 2
        ok, _ = store.verify_integrity()
        assert ok is True


def test_sqlite_persists_canonical_envelopes_and_migrates_legacy_db(tmp_path: Path) -> None:
    import json
    import uuid

    db_path = tmp_path / "legacy_migrate.db"
    # Create a pre-migration legacy schema without uem_envelope_json
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE scan_runs (
            run_id TEXT PRIMARY KEY, source_os TEXT, hostname TEXT,
            started_at TEXT, completed_at TEXT, duration_ms REAL,
            overall_status TEXT, summary_json TEXT, created_at_utc TEXT
        );
        CREATE TABLE inventory_snapshots (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id TEXT UNIQUE,
            run_id TEXT, snapshot_type TEXT, source_os TEXT, source_module TEXT,
            hostname TEXT, timestamp_utc TEXT, status TEXT, duration_ms REAL,
            warnings_json TEXT, error TEXT, reason_code TEXT, data_json TEXT, created_at_utc TEXT
        );
        CREATE TABLE monitoring_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE,
            run_id TEXT, event_type TEXT, source_os TEXT, source_module TEXT,
            timestamp_utc TEXT, severity_score INTEGER, data_json TEXT, created_at_utc TEXT
        );
        CREATE TABLE evidence_chain (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT, record_kind TEXT,
            record_id TEXT UNIQUE, payload_hash TEXT, prev_hash TEXT,
            chain_hash TEXT, created_at_utc TEXT
        );
        """
    )
    snap_id = str(uuid.uuid4())
    evt_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO scan_runs VALUES ('r-old','windows','OLD-PC','2026-01-01T00:00:00Z','2026-01-01T00:00:01Z',1.0,'OK','{}','2026-01-01T00:00:01Z')"
    )
    conn.execute(
        "INSERT INTO inventory_snapshots(snapshot_id,run_id,snapshot_type,source_os,source_module,hostname,timestamp_utc,status,duration_ms,warnings_json,error,reason_code,data_json,created_at_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (snap_id, 'r-old', 'SYSTEM_POSTURE', 'windows', 'system_info_scanner', 'OLD-PC', '2026-01-01T00:00:00Z', 'OK', 1.0, '[]', None, None, '{"hostname":"OLD-PC"}', '2026-01-01T00:00:01Z'),
    )
    conn.execute(
        "INSERT INTO monitoring_events(event_id,run_id,event_type,source_os,source_module,timestamp_utc,severity_score,data_json,created_at_utc) VALUES (?,?,?,?,?,?,?,?,?)",
        (evt_id, 'r-old', 'SCAN_RUN_COMPLETED', 'windows', 'scanner_manager', '2026-01-01T00:00:01Z', 0, '{"hostname":"OLD-PC"}', '2026-01-01T00:00:01Z'),
    )
    conn.commit()
    conn.close()

    with open_monitoring_store(db_path) as store:
        # Also save a new bundle after migration
        new_report = _make_report("run-new-canonical")
        new_bundle = UEMNormalizer().normalize_report(new_report)
        store.save_bundle(new_bundle, report=new_report)

        envelopes = store.get_canonical_events(limit=20)
        assert len(envelopes) == 5  # 2 legacy reconstructed + 3 new persisted
        for env in envelopes:
            assert env.to_prd_dict()["$schema"] == "https://aegis.ai/schemas/uem/v1.0.json"


def test_end_to_end_manager_to_uem_to_sqlite(tmp_path: Path) -> None:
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
                data={"hostname": "E2E-HOST"},
            )

    manager = ScannerManager([Stub("system_info_scanner"), Stub("network_scanner")])
    report = manager.run_all()
    bundle = UEMNormalizer().normalize_report(report)

    db_path = tmp_path / "e2e.db"
    with open_monitoring_store(db_path) as store:
        store.save_bundle(bundle, report=report)
        ok, _ = store.verify_integrity()
        assert ok is True
        assert store.stats()["inventory_snapshots"] == 2


def test_sqlite_views_expose_structured_rows(tmp_path: Path) -> None:
    now = utc_now_iso()
    report = ScanRunReport(
        run_id="run-views",
        source_os="windows",
        started_at=now,
        completed_at=now,
        duration_ms=10.0,
        overall_status="OK",
        summary={"total": 6, "ok": 6, "partial": 0, "permission_denied": 0, "unavailable": 0},
        results=[
            ScanResult(
                scanner_name="system_info_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "hostname": "AEGIS-PC",
                    "os_edition": "Windows 10",
                    "os_version": "10.0.19045",
                    "os_build": "19045.6466",
                    "os_architecture": "AMD64",
                    "domain_or_workgroup": "WORKGROUP",
                    "cpu": {"model": "Test CPU", "physical_cores": 4, "logical_cores": 8},
                    "ram": {"total_bytes": 1000, "available_bytes": 500, "percent_used": 50.0},
                    "boot": {"uptime_human": "1h 0m", "firmware_type": "UEFI", "secure_boot_enabled": True},
                },
            ),
            ScanResult(
                scanner_name="user_account_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "accounts": [
                        {
                            "username": "Admin",
                            "user_id": "S-1-5-21-1",
                            "enabled": True,
                            "is_admin": True,
                            "domain": "AEGIS-PC",
                            "groups": ["Administrators"],
                            "password_required": True,
                            "lockout": False,
                        }
                    ]
                },
            ),
            ScanResult(
                scanner_name="process_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "processes": [
                        {
                            "pid": 1234,
                            "ppid": 4,
                            "name": "python.exe",
                            "username": "Admin",
                            "executable_path": r"C:\Python\python.exe",
                            "command_line": "python.exe -m aegis",
                            "cpu_percent": 1.2,
                            "memory_rss_bytes": 2048,
                            "memory_percent": 0.5,
                            "sha256": "abc",
                            "signature": {"status": "Valid", "publisher": "Python Software Foundation"},
                        }
                    ]
                },
            ),
            ScanResult(
                scanner_name="services_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "services": [
                        {
                            "name": "WinDefend",
                            "display_name": "Defender",
                            "status": "running",
                            "start_type": "automatic",
                            "service_account": "LocalSystem",
                            "pid": 500,
                            "executable_path": r"C:\Defender\MsMpEng.exe",
                        }
                    ]
                },
            ),
            ScanResult(
                scanner_name="startup_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "entries": [
                        {
                            "name": "OneDrive",
                            "source": "REGISTRY",
                            "scope": "CURRENT_USER",
                            "enabled": True,
                            "executable_exists": True,
                            "executable_path": r"C:\OneDrive.exe",
                            "command": r"C:\OneDrive.exe /background",
                            "location": r"HKCU\Run",
                            "signature_status": "Valid",
                            "publisher": "Microsoft",
                        }
                    ]
                },
            ),
            ScanResult(
                scanner_name="network_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=1.0,
                data={
                    "listening_ports": [
                        {"protocol": "TCP", "local_address": "127.0.0.1", "local_port": 8080, "pid": 1234}
                    ],
                    "tcp_connections": [
                        {
                            "local_address": "127.0.0.1",
                            "local_port": 50000,
                            "remote_address": "127.0.0.1",
                            "remote_port": 8080,
                            "state": "ESTABLISHED",
                            "pid": 1234,
                        }
                    ],
                },
            ),
        ],
    )

    db_path = tmp_path / "views.db"
    bundle = UEMNormalizer().normalize_report(report)
    with open_monitoring_store(db_path) as store:
        store.save_bundle(bundle, report=report)

    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT hostname, cpu_model, secure_boot_enabled FROM v_system_info").fetchone() == (
            "AEGIS-PC",
            "Test CPU",
            1,
        )
        assert conn.execute("SELECT username, is_admin FROM v_user_accounts").fetchone() == ("Admin", 1)
        assert conn.execute("SELECT pid, name, signature_status FROM v_processes").fetchone() == (
            1234,
            "python.exe",
            "Valid",
        )
        assert conn.execute("SELECT name, status, pid FROM v_services").fetchone() == (
            "WinDefend",
            "running",
            500,
        )
        assert conn.execute("SELECT name, executable_exists FROM v_startup_entries").fetchone() == (
            "OneDrive",
            1,
        )
        assert conn.execute("SELECT protocol, local_port, pid FROM v_listening_ports").fetchone() == (
            "TCP",
            8080,
            1234,
        )
        assert conn.execute("SELECT remote_port, state FROM v_tcp_connections").fetchone() == (
            8080,
            "ESTABLISHED",
        )
    finally:
        conn.close()


def test_cli_single_scanner_generates_unique_run_ids(tmp_path: Path) -> None:
    from aegis.monitoring.__main__ import main

    db_path = tmp_path / "single.db"
    assert main(["--scanner", "network", "--quiet", "--db", str(db_path)]) == 0
    assert main(["--scanner", "network", "--quiet", "--db", str(db_path)]) == 0

    with open_monitoring_store(db_path) as store:
        stats = store.stats()
        assert stats["scan_runs"] == 2
        assert stats["inventory_snapshots"] == 2
        assert stats["monitoring_events"] == 2
        assert stats["evidence_chain_entries"] == 4
        ok, _ = store.verify_integrity()
        assert ok is True

    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT run_id, summary_json FROM scan_runs").fetchall()
        assert len({r[0] for r in rows}) == 2
    finally:
        conn.close()
