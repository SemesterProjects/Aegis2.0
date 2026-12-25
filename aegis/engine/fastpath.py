"""Synchronous deterministic Fast Path rule evaluator."""

from __future__ import annotations

import json
from typing import Any

from aegis.engine.rules import Alert, RuleStore, RuleType
from aegis.uem import Event


class FastPath:
    """Evaluates UEM events synchronously against deterministic rules."""

    def __init__(self, rules: RuleStore) -> None:
        self.rules = rules

    def evaluate(self, event: Event) -> list[Alert]:
        try:
            payload = event.payload_dict()
        except Exception:
            return []
        if not isinstance(payload, dict):
            return []

        text = json.dumps(payload, separators=(",", ":")).lower()
        alerts: list[Alert] = []
        for rule in self.rules.rules():
            if rule.type == RuleType.KNOWN_BAD_HASH:
                if rule.hash.lower() in text:
                    alerts.append(
                        Alert(
                            rule_type=rule.type,
                            event_id=event.event_id,
                            action="INTERCEPT_ALERT",
                            reason="known bad file hash",
                        )
                    )
            elif rule.type == RuleType.SUSPICIOUS_PARENT_CHILD:
                if (
                    rule.parent_name.lower() in text
                    and rule.child_name.lower() in text
                ):
                    alerts.append(
                        Alert(
                            rule_type=rule.type,
                            event_id=event.event_id,
                            action="INTERCEPT_ALERT",
                            reason="suspicious parent-child execution lineage",
                        )
                    )
            elif rule.type == RuleType.CANARY_MODIFY:
                if _is_canary_modification(payload, text, rule.canary_path):
                    alerts.append(
                        Alert(
                            rule_type=rule.type,
                            event_id=event.event_id,
                            action="INTERCEPT_ALERT",
                            reason="decoy canary modification",
                        )
                    )
        return alerts


def _is_canary_modification(payload: dict[str, Any], text: str, canary_path: str) -> bool:
    path = payload.get("path")
    if isinstance(path, str) and path.lower() == canary_path.lower():
        if payload.get("is_canary") is True:
            return True
    if canary_path.lower() not in text:
        return False
    for key, value in payload.items():
        if key.lower() == "is_canary" and value is True:
            return True
    return '"is_canary":true' in text
