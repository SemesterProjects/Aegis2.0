"""Tests for SQLite payload encryption-at-rest, key rotation, and migration."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.storage import (
    ENC_PREFIX,
    EncryptionKeyError,
    PayloadCipher,
    generate_key,
    open_monitoring_store,
)
from aegis.monitoring.uem import UEMNormalizer


def _sample_report(run_id: str = "run-enc-1") -> ScanRunReport:
    now = utc_now_iso()
    return ScanRunReport(
        run_id=run_id,
        source_os="windows",
        started_at=now,
        completed_at=now,
        duration_ms=5.0,
        overall_status="OK",
        summary={"total": 1, "ok": 1, "partial": 0, "permission_denied": 0, "unavailable": 0},
        results=[
            ScanResult(
                scanner_name="system_info_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=2.0,
                data={"hostname": "SECRET-ENDPOINT-01"},
            )
        ],
    )


def test_encrypted_db_hides_plaintext_and_rejects_wrong_key(tmp_path: Path) -> None:
    db_path = tmp_path / "encrypted.db"
    key = generate_key()
    wrong_key = generate_key()
    report = _sample_report()
    bundle = UEMNormalizer().normalize_report(report)

    with open_monitoring_store(db_path, cipher=PayloadCipher(key)) as store:
        store.save_bundle(bundle, report=report)
        ok, _ = store.verify_integrity()
        assert ok is True
        snaps = store.get_snapshots()
        assert snaps[0].data["hostname"] == "SECRET-ENDPOINT-01"

    # Raw SQLite file must contain ciphertext, never plaintext hostname inside data_json
    conn = sqlite3.connect(db_path)
    raw_data, raw_env = conn.execute(
        "SELECT data_json, uem_envelope_json FROM inventory_snapshots"
    ).fetchone()
    conn.close()
    assert raw_data.startswith(ENC_PREFIX)
    assert raw_env.startswith(ENC_PREFIX)
    assert "SECRET-ENDPOINT-01" not in raw_data

    # Missing key rejected
    with open_monitoring_store(db_path) as no_key_store:
        with pytest.raises(EncryptionKeyError):
            no_key_store.get_snapshots()

    # Wrong key rejected
    with open_monitoring_store(db_path, cipher=PayloadCipher(wrong_key)) as bad_store:
        with pytest.raises(EncryptionKeyError):
            bad_store.get_snapshots()
        with pytest.raises(EncryptionKeyError):
            bad_store.verify_integrity()


def test_encrypted_backup_restore_migration_and_key_rotation(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_plain.db"
    report = _sample_report("run-plain")
    bundle = UEMNormalizer().normalize_report(report)

    # Start with unencrypted DB
    with open_monitoring_store(db_path) as plain_store:
        plain_store.save_bundle(bundle, report=report)

    # Migrate in-place to key1
    key1 = generate_key()
    with open_monitoring_store(db_path, cipher=PayloadCipher(key1)) as store1:
        updated = store1.encrypt_existing_records()
        assert updated == 2  # 1 snapshot + 1 event
        ok, _ = store1.verify_integrity()
        assert ok is True

    # Backup and restore
    backup_path = tmp_path / "backup.db"
    shutil.copy2(db_path, backup_path)

    # Rotate key1 -> key2 on restored backup
    key2 = generate_key()
    with open_monitoring_store(backup_path, cipher=PayloadCipher(key2, key1)) as rot_store:
        rot_store.encrypt_existing_records()

    # New key2 alone reads & verifies restored backup
    with open_monitoring_store(backup_path, cipher=PayloadCipher(key2)) as final_store:
        assert final_store.get_snapshots()[0].data["hostname"] == "SECRET-ENDPOINT-01"
        ok, _ = final_store.verify_integrity()
        assert ok is True
