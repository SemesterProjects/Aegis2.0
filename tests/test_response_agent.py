"""Tests for policy-gated, HITL-enforced safe ResponseAgent."""

from __future__ import annotations

from pathlib import Path

from aegis.engine import (
    CaseState,
    DualPathEngine,
    FastPath,
    HITLCoordinator,
    HITLStore,
    PolicyEngine,
    ResponseAgent,
    Rule,
    RuleStore,
    RuleType,
)
from aegis.uem import Architecture, EventCategory, Host, OSType, new_event


def _make_alert_event():
    evt = new_event(
        "agt-1",
        "tenant-1",
        "FILE_MODIFY",
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(hostname="H1", os_type=OSType.WINDOWS, os_version="10", architecture=Architecture.X64),
        {"sha256": "badbad", "name": "dropper.exe"},
    )
    evt.severity_score = 90
    return evt


def test_response_agent_blocks_bypass_and_supports_reversible_quarantine(tmp_path: Path) -> None:
    allowed_dir = tmp_path / "sandbox"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    target = allowed_dir / "sample.bin"
    target.write_bytes(b"test-payload")
    outside_file = outside_dir / "keep.txt"
    outside_file.write_text("do not touch", encoding="utf-8")

    quarantine_dir = tmp_path / "quarantine"
    db_path = tmp_path / "hitl.db"
    engine = DualPathEngine(FastPath(RuleStore(Rule(type=RuleType.KNOWN_BAD_HASH, hash="badbad"))))
    policy = PolicyEngine(allowed_actions={"ADVISORY_ALERT", "QUARANTINE_FILE"})

    with HITLStore(db_path) as store:
        coord = HITLCoordinator(engine, store, policy=policy)
        agent = ResponseAgent(
            coord,
            quarantine_dir=quarantine_dir,
            allowed_quarantine_roots=[str(allowed_dir)],
        )

        # 1. Bypass attempt with nonexistent case
        missing_receipt = agent.emit_advisory_alert("no-such-case")
        assert missing_receipt.success is False

        # 2. Open case -> AWAITING_APPROVAL
        _, _, case = coord.process_event(_make_alert_event(), run_id="r1")
        assert case is not None
        assert case.state == CaseState.AWAITING_APPROVAL

        # 3. Bypass attempt BEFORE approval MUST fail and leave file untouched
        unapproved = agent.quarantine_file(case.case_id, target)
        assert unapproved.success is False
        assert target.is_file()

        # 4. Approve case -> quarantine outside allowed root MUST fail
        store.record_decision(
            case.case_id,
            approver_id="secops@local",
            approved=True,
            reason="Approved for isolated sandbox quarantine",
        )
        blocked_outside = agent.quarantine_file(case.case_id, outside_file)
        assert blocked_outside.success is False
        assert outside_file.is_file()

        # 5. New approved case -> quarantine allowed file + restore it cleanly
        _, _, case2 = coord.process_event(_make_alert_event(), run_id="r2")
        assert case2 is not None
        store.record_decision(
            case2.case_id,
            approver_id="secops@local",
            approved=True,
            reason="Quarantine test sample",
        )
        q_receipt = agent.quarantine_file(case2.case_id, target)
        assert q_receipt.success is True
        assert not target.is_file()

        restored_path = agent.restore_file(q_receipt.metadata["quarantine_id"])
        assert restored_path == target
        assert target.read_bytes() == b"test-payload"
