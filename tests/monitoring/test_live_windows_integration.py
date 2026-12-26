"""Live Windows integration tests (NO MOCKS — runs real OS collectors)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis.monitoring.platforms.windows import create_windows_manager
from aegis.monitoring.platforms.windows.file_system_win import WindowsFileSystemProvider
from aegis.monitoring.scanners.base import ScanStatus
from aegis.monitoring.scanners.file_system import FileSystemScanner
from aegis.monitoring.storage import PayloadCipher, generate_key, open_monitoring_store
from aegis.monitoring.uem import UEMNormalizer

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows-only live integration tests")


def test_live_windows_fast_scanners_and_encrypted_sqlite_end_to_end(tmp_path: Path) -> None:
    manager = create_windows_manager(include_signatures=False)
    report = manager.run_selected(
        [
            "services_scanner",
            "startup_scanner",
            "network_scanner",
            "installed_software_scanner",
        ]
    )
    assert len(report.results) == 4
    assert all(r.status in (ScanStatus.OK, ScanStatus.PARTIAL) for r in report.results)

    bundle = UEMNormalizer().normalize_report(report)
    assert len(bundle.canonical_events) >= 4

    db_path = tmp_path / "live_encrypted.db"
    key = generate_key()
    with open_monitoring_store(db_path, cipher=PayloadCipher(key)) as store:
        store.save_bundle(bundle, report=report)
        ok, msg = store.verify_integrity()
        assert ok is True, msg
        envelopes = store.get_canonical_events(limit=20)
        assert len(envelopes) >= 4


def test_live_windows_filesystem_entropy_and_privacy_boundary(tmp_path: Path) -> None:
    allowed = tmp_path / "approved"
    allowed.mkdir()
    exe = allowed / "sample.exe"
    exe.write_bytes(bytes(range(256)) * 4)

    res = FileSystemScanner(
        WindowsFileSystemProvider(allowed_dirs=[str(allowed)], include_signatures=False)
    ).scan()
    assert res.status == ScanStatus.OK
    assert res.data["total_files"] == 1
    file_entry = res.data["files"][0]
    assert len(file_entry["sha256"]) == 64
    assert file_entry["entropy_score"] is not None
    assert file_entry["entropy_score"] > 7.0
