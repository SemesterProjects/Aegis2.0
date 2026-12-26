"""Policy-gated, HITL-enforced safe Response Agent.

All actions default to NO_ACTION unless BOTH:
1. A durable human operator approval exists in `HITLStore` (`state == APPROVED`).
2. `PolicyEngine` explicitly allows the requested action.

For safety, file quarantine operates ONLY inside configured `allowed_quarantine_roots`
and is fully reversible via `restore_file()`.
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from aegis.engine.hitl import HITLCase, HITLCoordinator
from aegis.monitoring.logging_config import get_logger

logger = get_logger("engine.response")


def _now_iso() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass
class ResponseReceipt:
    """Immutable audit record of a policy-authorized response action."""

    receipt_id: str
    case_id: str
    action: str
    success: bool
    message: str
    executed_at_utc: str = field(default_factory=_now_iso)
    metadata: dict[str, str] = field(default_factory=dict)


class ResponseAgent:
    """Executes safe, reversible, HITL-approved response actions."""

    def __init__(
        self,
        coordinator: HITLCoordinator,
        *,
        quarantine_dir: str | Path,
        allowed_quarantine_roots: list[str] | None = None,
    ) -> None:
        self.coordinator = coordinator
        self.quarantine_dir = Path(quarantine_dir)
        self.allowed_quarantine_roots = [
            os.path.normcase(os.path.abspath(p))
            for p in (allowed_quarantine_roots or [])
        ]
        self.receipts: list[ResponseReceipt] = []

    def _is_path_allowed(self, target: Path) -> bool:
        if not self.allowed_quarantine_roots:
            return False
        norm = os.path.normcase(os.path.abspath(str(target)))
        sep = os.sep
        return any(
            norm == root or norm.startswith(root + sep)
            for root in self.allowed_quarantine_roots
        )

    def emit_advisory_alert(self, case_id: str) -> ResponseReceipt:
        """Emit an advisory alert strictly through HITLCoordinator + PolicyEngine."""
        ok, msg = self.coordinator.execute_response(case_id, "ADVISORY_ALERT")
        receipt = ResponseReceipt(
            receipt_id=str(uuid.uuid4()),
            case_id=case_id,
            action="ADVISORY_ALERT",
            success=ok,
            message=msg,
        )
        self.receipts.append(receipt)
        return receipt

    def quarantine_file(self, case_id: str, file_path: str | Path) -> ResponseReceipt:
        """Move an approved target file into reversible quarantine (HITL-gated)."""
        source = Path(file_path)
        meta: dict[str, str] = {"source_path": str(source)}

        def _do_quarantine(_case: HITLCase) -> None:
            if not self._is_path_allowed(source):
                raise PermissionError(
                    f"Refusing to quarantine path outside allowed roots: {source}"
                )
            if not source.is_file():
                raise FileNotFoundError(f"Quarantine target does not exist: {source}")
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            qid = str(uuid.uuid4())
            dest = self.quarantine_dir / f"{qid}.quar"
            manifest = self.quarantine_dir / f"{qid}.manifest.json"
            shutil.move(str(source), str(dest))
            manifest.write_text(
                json.dumps(
                    {
                        "quarantine_id": qid,
                        "original_path": str(source),
                        "quarantine_path": str(dest),
                        "case_id": case_id,
                        "quarantined_at_utc": _now_iso(),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            meta["quarantine_id"] = qid
            meta["quarantine_path"] = str(dest)
            logger.info("Quarantined %s -> %s (case=%s)", source, dest, case_id)

        ok, msg = self.coordinator.execute_response(
            case_id,
            "QUARANTINE_FILE",
            handler=_do_quarantine,
        )
        receipt = ResponseReceipt(
            receipt_id=str(uuid.uuid4()),
            case_id=case_id,
            action="QUARANTINE_FILE",
            success=ok,
            message=msg,
            metadata=meta,
        )
        self.receipts.append(receipt)
        return receipt

    def restore_file(self, quarantine_id: str) -> Path:
        """Restore a previously quarantined file using its manifest."""
        manifest_path = self.quarantine_dir / f"{quarantine_id}.manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Quarantine manifest not found: {quarantine_id}")
        info = json.loads(manifest_path.read_text(encoding="utf-8"))
        original = Path(info["original_path"])
        quarantined = Path(info["quarantine_path"])
        if not quarantined.is_file():
            raise FileNotFoundError(f"Quarantined file missing: {quarantined}")
        original.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(quarantined), str(original))
        manifest_path.unlink(missing_ok=True)
        logger.info("Restored quarantined file %s -> %s", quarantine_id, original)
        return original
