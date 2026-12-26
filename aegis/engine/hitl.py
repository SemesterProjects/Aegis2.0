"""Durable Dual-Path HITL workflow, read-only investigation, and Policy Engine."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Self

from aegis.engine.engine import DualPathEngine
from aegis.engine.rules import Alert
from aegis.monitoring.logging_config import get_logger
from aegis.uem import Event

logger = get_logger("engine.hitl")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class CaseState(str, Enum):
    RECEIVED = "RECEIVED"
    VALIDATED = "VALIDATED"
    FAST_PATH_PROCESSED = "FAST_PATH_PROCESSED"
    INVESTIGATION_PENDING = "INVESTIGATION_PENDING"
    INVESTIGATED = "INVESTIGATED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RESPONSE_COMPLETED = "RESPONSE_COMPLETED"
    RESPONSE_FAILED = "RESPONSE_FAILED"


_VALID_TRANSITIONS: dict[CaseState, set[CaseState]] = {
    CaseState.RECEIVED: {CaseState.VALIDATED},
    CaseState.VALIDATED: {CaseState.FAST_PATH_PROCESSED},
    CaseState.FAST_PATH_PROCESSED: {CaseState.INVESTIGATION_PENDING},
    CaseState.INVESTIGATION_PENDING: {CaseState.INVESTIGATED},
    CaseState.INVESTIGATED: {CaseState.AWAITING_APPROVAL},
    CaseState.AWAITING_APPROVAL: {CaseState.APPROVED, CaseState.REJECTED},
    CaseState.APPROVED: {CaseState.RESPONSE_COMPLETED, CaseState.RESPONSE_FAILED},
    CaseState.REJECTED: set(),
    CaseState.RESPONSE_COMPLETED: set(),
    CaseState.RESPONSE_FAILED: set(),
}


@dataclass
class HITLDecision:
    decision_id: str
    case_id: str
    approver_id: str
    decision: str
    reason: str
    evidence_ref: str
    decided_at_utc: str


@dataclass
class HITLCase:
    case_id: str
    event_id: str
    run_id: str
    event_type: str
    severity_score: int
    state: CaseState
    alerts: list[dict[str, Any]] = field(default_factory=list)
    investigation_summary: str = ""
    evidence_ref: str = ""
    proposed_action: str = "NO_ACTION"
    created_at_utc: str = ""
    updated_at_utc: str = ""


_HITL_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS hitl_cases (
    case_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity_score INTEGER NOT NULL,
    state TEXT NOT NULL,
    alerts_json TEXT NOT NULL,
    investigation_summary TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hitl_decisions (
    decision_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    decided_at_utc TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES hitl_cases(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_hitl_cases_state ON hitl_cases(state);
"""


class HITLStore:
    """Durable SQLite store for HITL cases and operator approval/rejection decisions."""

    def __init__(self, database_path: str | Path) -> None:
        self._db_path = str(database_path)
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_HITL_SCHEMA)
        self._conn.commit()

    def create_case(self, case: HITLCase) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO hitl_cases(
                    case_id, event_id, run_id, event_type, severity_score, state,
                    alerts_json, investigation_summary, evidence_ref, proposed_action,
                    created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.case_id,
                    case.event_id,
                    case.run_id,
                    case.event_type,
                    case.severity_score,
                    case.state.value,
                    json.dumps(case.alerts),
                    case.investigation_summary,
                    case.evidence_ref,
                    case.proposed_action,
                    case.created_at_utc,
                    case.updated_at_utc,
                ),
            )
            self._conn.commit()

    def transition(
        self,
        case_id: str,
        new_state: CaseState,
        *,
        investigation_summary: str | None = None,
        proposed_action: str | None = None,
        evidence_ref: str | None = None,
    ) -> HITLCase:
        with self._lock:
            case = self.get_case(case_id)
            if case is None:
                raise ValueError(f"Unknown HITL case: {case_id}")
            allowed = _VALID_TRANSITIONS.get(case.state, set())
            if new_state not in allowed:
                raise ValueError(
                    f"Invalid state transition: {case.state.value} -> {new_state.value}"
                )
            now = _utc_now_iso()
            self._conn.execute(
                """
                UPDATE hitl_cases
                SET state = ?,
                    investigation_summary = COALESCE(?, investigation_summary),
                    proposed_action = COALESCE(?, proposed_action),
                    evidence_ref = COALESCE(?, evidence_ref),
                    updated_at_utc = ?
                WHERE case_id = ?
                """,
                (
                    new_state.value,
                    investigation_summary,
                    proposed_action,
                    evidence_ref,
                    now,
                    case_id,
                ),
            )
            self._conn.commit()
            updated = self.get_case(case_id)
            assert updated is not None
            return updated

    def record_decision(
        self,
        case_id: str,
        *,
        approver_id: str,
        approved: bool,
        reason: str,
        evidence_ref: str = "",
    ) -> HITLDecision:
        if not approver_id.strip():
            raise ValueError("approver_id is required")
        if not reason.strip():
            raise ValueError("decision reason is required")
        target_state = CaseState.APPROVED if approved else CaseState.REJECTED
        decision = HITLDecision(
            decision_id=str(uuid.uuid4()),
            case_id=case_id,
            approver_id=approver_id.strip(),
            decision=target_state.value,
            reason=reason.strip(),
            evidence_ref=evidence_ref.strip(),
            decided_at_utc=_utc_now_iso(),
        )
        with self._lock:
            self.transition(case_id, target_state)
            self._conn.execute(
                """
                INSERT INTO hitl_decisions(
                    decision_id, case_id, approver_id, decision, reason, evidence_ref, decided_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.decision_id,
                    decision.case_id,
                    decision.approver_id,
                    decision.decision,
                    decision.reason,
                    decision.evidence_ref,
                    decision.decided_at_utc,
                ),
            )
            self._conn.commit()
        return decision

    def get_case(self, case_id: str) -> HITLCase | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hitl_cases WHERE case_id = ?",
                (case_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_case(row)

    def list_cases(self, *, state: CaseState | None = None) -> list[HITLCase]:
        with self._lock:
            if state is None:
                rows = self._conn.execute(
                    "SELECT * FROM hitl_cases ORDER BY created_at_utc ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM hitl_cases WHERE state = ? ORDER BY created_at_utc ASC",
                    (state.value,),
                ).fetchall()
        return [self._row_to_case(r) for r in rows]

    def get_latest_decision(self, case_id: str) -> HITLDecision | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM hitl_decisions
                WHERE case_id = ?
                ORDER BY decided_at_utc DESC
                LIMIT 1
                """,
                (case_id,),
            ).fetchone()
        if row is None:
            return None
        return HITLDecision(
            decision_id=row["decision_id"],
            case_id=row["case_id"],
            approver_id=row["approver_id"],
            decision=row["decision"],
            reason=row["reason"],
            evidence_ref=row["evidence_ref"],
            decided_at_utc=row["decided_at_utc"],
        )

    def _row_to_case(self, row: sqlite3.Row) -> HITLCase:
        return HITLCase(
            case_id=row["case_id"],
            event_id=row["event_id"],
            run_id=row["run_id"],
            event_type=row["event_type"],
            severity_score=int(row["severity_score"]),
            state=CaseState(row["state"]),
            alerts=json.loads(row["alerts_json"]),
            investigation_summary=row["investigation_summary"],
            evidence_ref=row["evidence_ref"],
            proposed_action=row["proposed_action"],
            created_at_utc=row["created_at_utc"],
            updated_at_utc=row["updated_at_utc"],
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class ReadOnlyInvestigator:
    """Performs strictly read-only evidence triage for Slow Path alerts."""

    def investigate(self, event: Event, alerts: list[Alert]) -> tuple[str, str]:
        reasons = [a.reason for a in alerts] or [f"severity={event.severity_score}"]
        summary = (
            f"Read-only triage for {event.event_type} ({event.event_id}): "
            + "; ".join(reasons)
        )
        proposed_action = "ADVISORY_ALERT" if (alerts or event.severity_score >= 50) else "NO_ACTION"
        return summary, proposed_action


class PolicyEngine:
    """Checks policy rules and durable human approval before any response action."""

    def __init__(self, allowed_actions: set[str] | None = None) -> None:
        self.allowed_actions = (
            set(allowed_actions)
            if allowed_actions is not None
            else {"ADVISORY_ALERT", "QUARANTINE_PROPOSAL", "ISOLATE_PROPOSAL"}
        )

    def authorize(
        self,
        case: HITLCase | None,
        decision: HITLDecision | None,
        action: str,
    ) -> tuple[bool, str]:
        if case is None:
            return False, "case not found"
        if case.state != CaseState.APPROVED:
            return False, f"case state is {case.state.value}, not APPROVED"
        if decision is None or decision.decision != CaseState.APPROVED.value:
            return False, "missing human approval decision"
        if not decision.approver_id.strip():
            return False, "missing approver identity"
        if action not in self.allowed_actions:
            return False, f"action {action!r} is disallowed by policy"
        return True, "authorized"


class HITLCoordinator:
    """Integrates DualPathEngine, read-only investigation, PolicyEngine, and HITLStore."""

    def __init__(
        self,
        engine: DualPathEngine,
        hitl_store: HITLStore,
        *,
        investigator: ReadOnlyInvestigator | None = None,
        policy: PolicyEngine | None = None,
    ) -> None:
        self.engine = engine
        self.store = hitl_store
        self.investigator = investigator or ReadOnlyInvestigator()
        self.policy = policy or PolicyEngine()

    def process_event(
        self,
        event: Event,
        *,
        run_id: str = "",
        evidence_ref: str = "",
    ) -> tuple[list[Alert], bool, HITLCase | None]:
        """Validate, run Fast/Slow paths, and open a durable HITL case if alerted or >=50."""
        now = _utc_now_iso()
        event.validate()
        alerts, queued = self.engine.process(event)

        if not alerts and event.severity_score < 50:
            return alerts, queued, None

        case = HITLCase(
            case_id=str(uuid.uuid4()),
            event_id=event.event_id,
            run_id=run_id,
            event_type=event.event_type,
            severity_score=event.severity_score,
            state=CaseState.RECEIVED,
            alerts=[
                {
                    "rule_type": a.rule_type.value,
                    "action": a.action,
                    "reason": a.reason,
                }
                for a in alerts
            ],
            evidence_ref=evidence_ref or event.event_id,
            created_at_utc=now,
            updated_at_utc=now,
        )
        self.store.create_case(case)
        self.store.transition(case.case_id, CaseState.VALIDATED)
        self.store.transition(case.case_id, CaseState.FAST_PATH_PROCESSED)
        self.store.transition(case.case_id, CaseState.INVESTIGATION_PENDING)

        summary, proposed = self.investigator.investigate(event, alerts)
        self.store.transition(
            case.case_id,
            CaseState.INVESTIGATED,
            investigation_summary=summary,
            proposed_action=proposed,
        )
        final_case = self.store.transition(case.case_id, CaseState.AWAITING_APPROVAL)
        return alerts, queued, final_case

    def execute_response(
        self,
        case_id: str,
        action: str,
        handler: Callable[[HITLCase], None] | None = None,
    ) -> tuple[bool, str]:
        """Execute a response ONLY if PolicyEngine + durable human approval authorize it."""
        case = self.store.get_case(case_id)
        decision = self.store.get_latest_decision(case_id)
        allowed, reason = self.policy.authorize(case, decision, action)
        if not allowed:
            logger.warning("Blocked response action %r for case %s: %s", action, case_id, reason)
            return False, reason

        try:
            if handler is not None and case is not None:
                handler(case)
            self.store.transition(case_id, CaseState.RESPONSE_COMPLETED)
            return True, "response completed"
        except Exception as exc:
            logger.error("Response action failed for case %s: %s", case_id, exc)
            self.store.transition(case_id, CaseState.RESPONSE_FAILED)
            return False, str(exc)
