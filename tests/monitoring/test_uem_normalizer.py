"""Unit tests for OS-independent UEM normalization."""

from __future__ import annotations

import json

import pytest

from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.uem import (
    SCHEMA_URL,
    CanonicalEventCategory,
    CanonicalUEMEnvelope,
    InventorySnapshot,
    MonitoringEvent,
    RecordKind,
    UEMNormalizer,
    UEMValidationError,
)
from aegis.uem import Architecture, EventCategory, Host, OSType


def test_normalize_report_distinguishes_snapshots_and_events() -> None:
    now = utc_now_iso()
    report = ScanRunReport(
        run_id="run-123",
        source_os="windows",
        started_at=now,
        completed_at=now,
        duration_ms=42.5,
        overall_status="PARTIAL",
        summary={"total": 3, "ok": 2, "partial": 0, "permission_denied": 0, "unavailable": 1},
        results=[
            ScanResult(
                scanner_name="system_info_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=10.0,
                data={"hostname": "AEGIS-PC"},
            ),
            ScanResult(
                scanner_name="startup_scanner",
                source_os="windows",
                status=ScanStatus.OK,
                started_at=now,
                completed_at=now,
                duration_ms=12.0,
                data={
                    "missing_executables": 1,
                    "entries": [{"name": "GhostApp", "executable_exists": False}],
                },
            ),
            ScanResult(
                scanner_name="network_scanner",
                source_os="windows",
                status=ScanStatus.UNAVAILABLE,
                started_at=now,
                completed_at=now,
                duration_ms=20.5,
                error="WMI down",
                reason_code="COLLECTION_UNAVAILABLE",
            ),
        ],
    )

    bundle = UEMNormalizer().normalize_report(report)
    assert bundle.hostname == "AEGIS-PC"
    assert len(bundle.snapshots) == 3
    assert bundle.snapshots[0].record_kind == RecordKind.INVENTORY_SNAPSHOT.value
    assert bundle.snapshots[0].snapshot_type == "SYSTEM_POSTURE"
    assert bundle.snapshots[1].snapshot_type == "STARTUP_INVENTORY"
    assert bundle.snapshots[2].snapshot_type == "NETWORK_POSTURE"

    event_types = [e.event_type for e in bundle.events]
    assert "STARTUP_MISSING_EXECUTABLE" in event_types
    assert "SCANNER_FAILED" in event_types
    assert "SCAN_RUN_COMPLETED" in event_types
    for evt in bundle.events:
        assert evt.record_kind == RecordKind.MONITORING_EVENT.value

    encoded = json.dumps(bundle.to_dict())
    assert json.loads(encoded)["hostname"] == "AEGIS-PC"


def test_snapshot_bridges_to_legacy_uem_event() -> None:
    snap = InventorySnapshot(
        snapshot_type="SYSTEM_POSTURE",
        source_os="windows",
        source_module="system_info_scanner",
        status="OK",
        data={"hostname": "AEGIS-PC"},
    )
    host = Host(
        hostname="AEGIS-PC",
        ip_address="127.0.0.1",
        os_type=OSType.WINDOWS,
        os_version="10.0.19045",
        architecture=Architecture.X64,
    )
    legacy = snap.to_uem_event("agent-1", "tenant-1", host)
    legacy.validate()
    assert legacy.event_category == EventCategory.BASELINE_INVENTORY
    assert legacy.event_type == "SYSTEM_POSTURE"


def test_uem_validation_rejects_invalid_records() -> None:
    bad_event = MonitoringEvent(
        event_type="",
        source_os="windows",
        source_module="process_scanner",
        severity_score=150,
    )
    with pytest.raises(UEMValidationError):
        bad_event.validate()


def test_normalize_phase2_scanners_and_derived_events() -> None:
    now = utc_now_iso()
    report = ScanRunReport(
        run_id="run-phase2",
        source_os="windows",
        started_at=now,
        completed_at=now,
        duration_ms=25.0,
        overall_status="OK",
        summary={"total": 6, "ok": 6, "partial": 0, "permission_denied": 0, "unavailable": 0},
        results=[
            ScanResult("firewall_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"firewall_enabled": False}),
            ScanResult("security_config_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"defender": {"status": "DISABLED"}}),
            ScanResult("file_system_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"total_files": 0}),
            ScanResult("scheduled_tasks_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"unusual_location_tasks": 1, "tasks": [{"name": "EvilTask", "unusual_location": True}]}),
            ScanResult("event_log_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"events": [{"event_id": 1102}]}),
            ScanResult("installed_software_scanner", "windows", ScanStatus.OK, now, now, 1.0, {"total_applications": 10}),
        ],
    )
    bundle = UEMNormalizer().normalize_report(report, hostname="AEGIS-PC")
    snap_types = [s.snapshot_type for s in bundle.snapshots]
    assert snap_types == [
        "FIREWALL_POSTURE",
        "SECURITY_POSTURE",
        "FILE_SYSTEM_INVENTORY",
        "SCHEDULED_TASKS_INVENTORY",
        "EVENT_LOG_INVENTORY",
        "INSTALLED_SOFTWARE_INVENTORY",
    ]
    evt_types = {e.event_type for e in bundle.events}
    assert {
        "FIREWALL_DISABLED",
        "SECURITY_PROTECTION_DISABLED",
        "SCHEDULED_TASK_UNUSUAL_LOCATION",
        "EVENT_LOG_CLEARED",
        "SCAN_RUN_COMPLETED",
    }.issubset(evt_types)
    # Canonical envelopes produced for every snapshot + every event
    assert len(bundle.canonical_events) == len(bundle.snapshots) + len(bundle.events)
    assert any(
        c.event_category == CanonicalEventCategory.BASELINE_INVENTORY
        for c in bundle.canonical_events
    )
    assert any(
        c.event_category == CanonicalEventCategory.CONTINUOUS_TELEMETRY
        for c in bundle.canonical_events
    )


def test_canonical_uem_envelope_validation_and_schema_version() -> None:
    snap = InventorySnapshot(
        snapshot_type="SYSTEM_POSTURE",
        source_os="windows",
        source_module="system_info_scanner",
        status="OK",
        hostname="AEGIS-PC",
        data={"hostname": "AEGIS-PC"},
    )
    env = snap.to_canonical_envelope(agent_id="agt-1", tenant_id="ten-1")
    prd_dict = env.to_prd_dict()
    assert prd_dict["$schema"] == SCHEMA_URL
    assert prd_dict["agent_id"] == "agt-1"
    assert prd_dict["tenant_id"] == "ten-1"
    assert prd_dict["host"]["hostname"] == "AEGIS-PC"
    assert prd_dict["event_category"] == "BASELINE_INVENTORY"

    # Reject unsupported schema version
    bad_dict = dict(prd_dict)
    bad_dict["$schema"] = "https://aegis.ai/schemas/uem/v99.0.json"
    with pytest.raises(UEMValidationError):
        CanonicalUEMEnvelope.from_prd_dict(bad_dict)

    # Reject missing required agent_id
    missing_agent = dict(prd_dict)
    missing_agent["agent_id"] = ""
    with pytest.raises(UEMValidationError):
        CanonicalUEMEnvelope.from_prd_dict(missing_agent)

    # Reject bad snapshot schema_version
    bad_snap = InventorySnapshot(
        snapshot_type="SYSTEM_POSTURE",
        source_os="windows",
        source_module="system_info_scanner",
        status="OK",
        schema_version="2.0",
    )
    with pytest.raises(UEMValidationError):
        bad_snap.validate()
