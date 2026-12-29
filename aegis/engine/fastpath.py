"""Synchronous deterministic Fast Path rule evaluator (structured field matching)."""

from __future__ import annotations

from typing import Any

from aegis.engine.rules import Alert, RuleStore, RuleType
from aegis.uem import Event


def _iter_dicts(node: Any) -> list[dict[str, Any]]:
    """Collect the root dict and nested sub-dicts (e.g. `data`, `file`, `process`)."""
    found: list[dict[str, Any]] = []
    stack: list[Any] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            found.append(current)
            for value in current.values():
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)
    return found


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

        dicts = _iter_dicts(payload)
        alerts: list[Alert] = []
        for rule in self.rules.rules():
            if rule.type == RuleType.KNOWN_BAD_HASH:
                if _matches_known_hash(dicts, rule.hash):
                    alerts.append(
                        Alert(
                            rule_type=rule.type,
                            event_id=event.event_id,
                            action="INTERCEPT_ALERT",
                            reason="known bad file hash",
                        )
                    )
            elif rule.type == RuleType.SUSPICIOUS_PARENT_CHILD:
                if _matches_suspicious_lineage(dicts, rule.parent_name, rule.child_name):
                    alerts.append(
                        Alert(
                            rule_type=rule.type,
                            event_id=event.event_id,
                            action="INTERCEPT_ALERT",
                            reason="suspicious parent-child execution lineage",
                        )
                    )
            elif rule.type == RuleType.CANARY_MODIFY and _matches_canary_modification(dicts, rule.canary_path):
                alerts.append(
                    Alert(
                        rule_type=rule.type,
                        event_id=event.event_id,
                        action="INTERCEPT_ALERT",
                        reason="decoy canary modification",
                    )
                )
        return alerts


def _matches_known_hash(dicts: list[dict[str, Any]], target_hash: str) -> bool:
    needle = target_hash.strip().lower()
    if not needle:
        return False
    for d in dicts:
        for key in ("sha256", "md5", "sha1", "hash"):
            val = d.get(key)
            if isinstance(val, str) and val.strip().lower() == needle:
                return True
    return False


def _matches_suspicious_lineage(
    dicts: list[dict[str, Any]], parent_name: str, child_name: str
) -> bool:
    p_target = parent_name.strip().lower()
    c_target = child_name.strip().lower()
    if not p_target or not c_target:
        return False
    for d in dicts:
        name_val = str(d.get("name") or d.get("process_name") or "").strip().lower()
        parent_val = str(d.get("parent") or d.get("parent_name") or "").strip().lower()
        if name_val == c_target and parent_val == p_target:
            return True
    return False


def _matches_canary_modification(dicts: list[dict[str, Any]], canary_path: str) -> bool:
    target = canary_path.strip().lower()
    if not target:
        return False
    for d in dicts:
        path_val = d.get("path")
        is_canary = d.get("is_canary") is True or d.get("is_canary_file") is True
        if isinstance(path_val, str) and path_val.strip().lower() == target and is_canary:
            return True
    return False
