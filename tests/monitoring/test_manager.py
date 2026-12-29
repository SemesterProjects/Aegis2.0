"""Unit tests for the central ScannerManager."""

from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScannerManager


@dataclass
class StubScanner:
    name: str
    status: ScanStatus = ScanStatus.OK
    raise_unhandled: bool = False
    source_os: str = "windows"

    def scan(self) -> ScanResult:
        if self.raise_unhandled:
            raise RuntimeError("unexpected crash")
        now = utc_now_iso()
        return ScanResult(
            scanner_name=self.name,
            source_os=self.source_os,
            status=self.status,
            started_at=now,
            completed_at=now,
            duration_ms=1.0,
            data={"ok": True},
        )


def test_manager_lists_and_runs_all_scanners() -> None:
    scanners = [
        StubScanner("system_info_scanner"),
        StubScanner("user_account_scanner"),
        StubScanner("process_scanner"),
        StubScanner("services_scanner"),
        StubScanner("startup_scanner"),
        StubScanner("network_scanner"),
    ]
    manager = ScannerManager(scanners)
    assert manager.list_scanners() == [s.name for s in scanners]

    report = manager.run_all()
    assert report.overall_status == "OK"
    assert report.summary == {
        "total": 6,
        "ok": 6,
        "partial": 0,
        "permission_denied": 0,
        "unavailable": 0,
    }
    assert len(report.results) == 6
    encoded = json.dumps(report.to_dict())
    assert json.loads(encoded)["overall_status"] == "OK"


def test_manager_run_one_and_unknown_scanner() -> None:
    manager = ScannerManager([StubScanner("system_info_scanner"), StubScanner("network_scanner")])
    res = manager.run_one("network_scanner")
    assert res.scanner_name == "network_scanner"
    assert res.status == ScanStatus.OK

    with pytest.raises(ValueError, match="Unknown scanner"):
        manager.run_one("nonexistent_scanner")


def test_manager_continues_when_one_scanner_crashes() -> None:
    manager = ScannerManager(
        [
            StubScanner("system_info_scanner"),
            StubScanner("broken_scanner", raise_unhandled=True),
            StubScanner("network_scanner"),
        ]
    )
    report = manager.run_all()

    assert report.overall_status == "PARTIAL"
    assert report.summary["total"] == 3
    assert report.summary["ok"] == 2
    assert report.summary["unavailable"] == 1
    assert report.results[1].scanner_name == "broken_scanner"
    assert report.results[1].status == ScanStatus.UNAVAILABLE
    assert "unexpected crash" in (report.results[1].error or "")
    assert report.results[2].scanner_name == "network_scanner"
    assert report.results[2].status == ScanStatus.OK


def test_manager_run_selected_subset_and_unknown() -> None:
    manager = ScannerManager(
        [
            StubScanner("system_info_scanner"),
            StubScanner("process_scanner"),
            StubScanner("network_scanner"),
        ]
    )
    report = manager.run_selected(["system_info_scanner", "network_scanner"])
    assert report.overall_status == "OK"
    assert [r.scanner_name for r in report.results] == [
        "system_info_scanner",
        "network_scanner",
    ]

    with pytest.raises(ValueError, match="Unknown scanner"):
        manager.run_selected(["system_info_scanner", "missing_scanner"])


def test_create_windows_manager_registers_all_12_scanners() -> None:
    from aegis.monitoring.platforms.windows import create_windows_manager

    manager = create_windows_manager(include_signatures=False)
    assert manager.list_scanners() == [
        "system_info_scanner",
        "user_account_scanner",
        "process_scanner",
        "services_scanner",
        "startup_scanner",
        "network_scanner",
        "firewall_scanner",
        "security_config_scanner",
        "file_system_scanner",
        "scheduled_tasks_scanner",
        "event_log_scanner",
        "installed_software_scanner",
    ]


def test_manager_isolates_slow_scanner_timeout() -> None:
    import time

    class SlowScanner:
        name = "slow_scanner"
        source_os = "windows"

        def scan(self) -> ScanResult:
            time.sleep(0.5)
            return StubScanner("slow_scanner").scan()

    manager = ScannerManager(
        [SlowScanner(), StubScanner("fast_scanner")],
        scanner_timeout_seconds=0.05,
    )
    report = manager.run_all()
    assert report.overall_status == "PARTIAL"
    assert report.results[0].reason_code == "SCANNER_TIMEOUT"
    assert report.results[0].status == ScanStatus.UNAVAILABLE
    assert report.results[1].status == ScanStatus.OK
