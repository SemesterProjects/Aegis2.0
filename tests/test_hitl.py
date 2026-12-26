"""Unit and integration tests for Dual-Path Engine + durable HITL workflow."""

from __future__ import annotations

from pathlib import Path

from aegis.engine import (
    CaseState,
    DualPathEngine,
    FastPath,
    HITLCoordinator,
    HITLStore,
    PolicyEngine,
    Rule,
    RuleStore,
    RuleType,
    SlowPath,
)
from aegis.uem import Architecture, EventCategory, Host, OSType, new_event


class _SlowCollector:
    def __init__(self) -> None:
        self.batches = []

    def send(self, events) -> None:
        self.batches.append(list(events))


def _make_event(payload: dict, severity: int = 75):
    evt = new_event(
        "agt-1",
        "tenant-1",
        "PROCESS_START",
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(hostname="HOST-1", os_type=OSType.WINDOWS, os_version="10", architecture=Architecture.X64),
        payload,
    )
    evt.severity_score = severity
    return evt


def test_hitl_full_approval_and_restart_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "hitl.db"
    slow_transport = _SlowCollector()
    slow = SlowPath(slow_transport, queue_size=50, max_batch=1, flush_rate=0.005)
    rules = RuleStore(Rule(type=RuleType.KNOWN_BAD_HASH, hash="deadbeef"))
    engine = DualPathEngine(FastPath(rules), slow)
    engine.start()
    try:
        with HITLStore(db_path) as store:
            coord = HITLCoordinator(engine, store)
            evt = _make_event({"sha256": "DEADBEEF", "name": "evil.exe"}, severity=90)
            alerts, queued, case = coord.process_event(evt, run_id="run-1")

            assert len(alerts) == 1
            assert queued is True
            assert case is not None
            assert case.state == CaseState.AWAITING_APPROVAL
            assert "Read-only triage" in case.investigation_summary
            case_id = case.case_id

            # Missing approval MUST block response (default no-action)
            ran = []
            ok, msg = coord.execute_response(
                case_id,
                "ADVISORY_ALERT",
                handler=lambda c: ran.append(c.case_id),
            )
            assert ok is False
            assert "not APPROVED" in msg
            assert ran == []

        # Reopen HITLStore (simulates service restart) -> pending approval preserved
        with HITLStore(db_path) as reopened:
            persisted = reopened.get_case(case_id)
            assert persisted is not None
            assert persisted.state == CaseState.AWAITING_APPROVAL

            decision = reopened.record_decision(
                case_id,
                approver_id="operator@aegis.local",
                approved=True,
                reason="Verified malicious hash in VirusTotal",
                evidence_ref=evt.event_id,
            )
            assert decision.decision == "APPROVED"

            coord2 = HITLCoordinator(engine, reopened)
            # Policy violation MUST block disallowed action even when approved
            ok_bad, msg_bad = coord2.execute_response(case_id, "WIPE_DISK")
            assert ok_bad is False
            assert "disallowed by policy" in msg_bad

            # Allowed action succeeds and transitions to RESPONSE_COMPLETED
            executed = []
            ok_good, _ = coord2.execute_response(
                case_id,
                "ADVISORY_ALERT",
                handler=lambda c: executed.append(c.case_id),
            )
            assert ok_good is True
            assert executed == [case_id]
            final_case = reopened.get_case(case_id)
            assert final_case is not None
            assert final_case.state == CaseState.RESPONSE_COMPLETED
    finally:
        engine.stop()


def test_hitl_rejection_blocks_response(tmp_path: Path) -> None:
    db_path = tmp_path / "hitl_reject.db"
    engine = DualPathEngine(FastPath(RuleStore()))
    with HITLStore(db_path) as store:
        coord = HITLCoordinator(engine, store, policy=PolicyEngine())
        evt = _make_event({"name": "powershell.exe"}, severity=75)
        _, _, case = coord.process_event(evt, run_id="run-2")
        assert case is not None

        store.record_decision(
            case.case_id,
            approver_id="secops-lead",
            approved=False,
            reason="False positive admin script",
        )
        ok, msg = coord.execute_response(case.case_id, "ADVISORY_ALERT")
        assert ok is False
        assert "REJECTED" in msg
