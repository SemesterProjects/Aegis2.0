"""OS-independent UEM normalizer converting scanner results to snapshots and events."""

from __future__ import annotations

import socket

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import ScanResult, ScanStatus, utc_now_iso
from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.uem.canonical import (
    CanonicalHost,
    CanonicalUEMEnvelope,
    build_local_host,
)
from aegis.monitoring.uem.schema import (
    InventorySnapshot,
    MonitoringEvent,
    NormalizedBundle,
)

logger = get_logger("uem.normalizer")

SCANNER_TO_SNAPSHOT_TYPE: dict[str, str] = {
    "system_info_scanner": "SYSTEM_POSTURE",
    "user_account_scanner": "USER_ACCOUNT_INVENTORY",
    "process_scanner": "PROCESS_INVENTORY",
    "services_scanner": "SERVICES_INVENTORY",
    "startup_scanner": "STARTUP_INVENTORY",
    "network_scanner": "NETWORK_POSTURE",
    "firewall_scanner": "FIREWALL_POSTURE",
    "security_config_scanner": "SECURITY_POSTURE",
    "file_system_scanner": "FILE_SYSTEM_INVENTORY",
    "scheduled_tasks_scanner": "SCHEDULED_TASKS_INVENTORY",
    "event_log_scanner": "EVENT_LOG_INVENTORY",
    "installed_software_scanner": "INSTALLED_SOFTWARE_INVENTORY",
}


class UEMNormalizer:
    """Transforms OS-independent ScanResult / ScanRunReport objects into UEM records."""

    def __init__(
        self,
        *,
        agent_id: str = "aegis-local-agent",
        tenant_id: str = "local-tenant",
    ) -> None:
        self.agent_id = agent_id
        self.tenant_id = tenant_id

    def normalize_result(
        self,
        result: ScanResult,
        *,
        run_id: str = "",
        hostname: str = "",
    ) -> tuple[InventorySnapshot, list[MonitoringEvent]]:
        snapshot_type = SCANNER_TO_SNAPSHOT_TYPE.get(
            result.scanner_name,
            result.scanner_name.upper(),
        )
        status_str = (
            result.status.value if hasattr(result.status, "value") else str(result.status)
        )
        resolved_host = hostname or str(result.data.get("hostname") or "")

        snapshot = InventorySnapshot(
            snapshot_type=snapshot_type,
            source_os=result.source_os,
            source_module=result.scanner_name,
            status=status_str,
            data=dict(result.data),
            run_id=run_id,
            hostname=resolved_host,
            timestamp=result.completed_at or utc_now_iso(),
            duration_ms=result.duration_ms,
            warnings=list(result.warnings),
            error=result.error,
            reason_code=result.reason_code,
        )
        snapshot.validate()

        events: list[MonitoringEvent] = []
        if status_str in (ScanStatus.PERMISSION_DENIED.value, ScanStatus.UNAVAILABLE.value):
            evt = MonitoringEvent(
                event_type="SCANNER_FAILED",
                source_os=result.source_os,
                source_module=result.scanner_name,
                severity_score=50 if status_str == ScanStatus.UNAVAILABLE.value else 25,
                run_id=run_id,
                data={
                    "status": status_str,
                    "reason_code": result.reason_code,
                    "error": result.error,
                },
            )
            evt.validate()
            events.append(evt)

        if result.scanner_name == "startup_scanner":
            missing = int(result.data.get("missing_executables") or 0)
            if missing > 0:
                missing_names = [
                    e.get("name", "")
                    for e in (result.data.get("entries") or [])
                    if isinstance(e, dict) and e.get("executable_exists") is False
                ]
                evt = MonitoringEvent(
                    event_type="STARTUP_MISSING_EXECUTABLE",
                    source_os=result.source_os,
                    source_module=result.scanner_name,
                    severity_score=25,
                    run_id=run_id,
                    data={
                        "missing_count": missing,
                        "entry_names": missing_names,
                    },
                )
                evt.validate()
                events.append(evt)

        if result.scanner_name == "firewall_scanner" and result.data.get("firewall_enabled") is False:
            evt = MonitoringEvent(
                event_type="FIREWALL_DISABLED",
                source_os=result.source_os,
                source_module=result.scanner_name,
                severity_score=75,
                run_id=run_id,
                data={"firewall_enabled": False},
            )
            evt.validate()
            events.append(evt)

        if result.scanner_name == "security_config_scanner":
            defender = result.data.get("defender") or {}
            if isinstance(defender, dict) and defender.get("status") == "DISABLED":
                evt = MonitoringEvent(
                    event_type="SECURITY_PROTECTION_DISABLED",
                    source_os=result.source_os,
                    source_module=result.scanner_name,
                    severity_score=75,
                    run_id=run_id,
                    data={"component": "defender_realtime_protection"},
                )
                evt.validate()
                events.append(evt)

        if result.scanner_name == "scheduled_tasks_scanner":
            unusual = int(result.data.get("unusual_location_tasks") or 0)
            if unusual > 0:
                names = [
                    t.get("name", "")
                    for t in (result.data.get("tasks") or [])
                    if isinstance(t, dict) and t.get("unusual_location") is True
                ]
                evt = MonitoringEvent(
                    event_type="SCHEDULED_TASK_UNUSUAL_LOCATION",
                    source_os=result.source_os,
                    source_module=result.scanner_name,
                    severity_score=50,
                    run_id=run_id,
                    data={"count": unusual, "task_names": names},
                )
                evt.validate()
                events.append(evt)

        if result.scanner_name == "event_log_scanner":
            cleared = [
                e for e in (result.data.get("events") or [])
                if isinstance(e, dict) and e.get("event_id") in (104, 1102)
            ]
            if cleared:
                evt = MonitoringEvent(
                    event_type="EVENT_LOG_CLEARED",
                    source_os=result.source_os,
                    source_module=result.scanner_name,
                    severity_score=75,
                    run_id=run_id,
                    data={"count": len(cleared)},
                )
                evt.validate()
                events.append(evt)

        return snapshot, events

    def normalize_report(
        self,
        report: ScanRunReport,
        *,
        hostname: str = "",
    ) -> NormalizedBundle:
        resolved_host = hostname
        if not resolved_host:
            for res in report.results:
                if res.scanner_name == "system_info_scanner" and res.data.get("hostname"):
                    resolved_host = str(res.data["hostname"])
                    break
        if not resolved_host:
            resolved_host = socket.gethostname()

        snapshots: list[InventorySnapshot] = []
        events: list[MonitoringEvent] = []
        for res in report.results:
            snap, derived_events = self.normalize_result(
                res,
                run_id=report.run_id,
                hostname=resolved_host,
            )
            snapshots.append(snap)
            events.extend(derived_events)

        summary_event = MonitoringEvent(
            event_type="SCAN_RUN_COMPLETED",
            source_os=report.source_os,
            source_module="scanner_manager",
            severity_score=0,
            run_id=report.run_id,
            timestamp=report.completed_at or utc_now_iso(),
            data={
                "hostname": resolved_host,
                "overall_status": report.overall_status,
                "duration_ms": report.duration_ms,
                "summary": dict(report.summary),
            },
        )
        summary_event.validate()
        events.append(summary_event)

        host_obj: CanonicalHost = build_local_host(
            hostname=resolved_host,
            os_type=report.source_os,
        )
        canonical_events: list[CanonicalUEMEnvelope] = [
            snap.to_canonical_envelope(
                agent_id=self.agent_id,
                tenant_id=self.tenant_id,
                host=host_obj,
            )
            for snap in snapshots
        ]
        canonical_events.extend(
            evt.to_canonical_envelope(
                agent_id=self.agent_id,
                tenant_id=self.tenant_id,
                host=host_obj,
                hostname=resolved_host,
            )
            for evt in events
        )

        logger.info(
            "Normalized run %s into %d snapshot(s), %d event(s), %d canonical UEM envelope(s)",
            report.run_id,
            len(snapshots),
            len(events),
            len(canonical_events),
        )
        return NormalizedBundle(
            run_id=report.run_id,
            source_os=report.source_os,
            hostname=resolved_host,
            timestamp=report.completed_at or utc_now_iso(),
            snapshots=snapshots,
            events=events,
            canonical_events=canonical_events,
        )
