"""Deterministic detection rules and thread-safe rule store."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import Enum


class RuleType(str, Enum):
    KNOWN_BAD_HASH = "KNOWN_BAD_HASH"
    SUSPICIOUS_PARENT_CHILD = "SUSPICIOUS_PARENT_CHILD"
    CANARY_MODIFY = "CANARY_MODIFY"


@dataclass
class Rule:
    type: RuleType
    hash: str = ""
    parent_name: str = ""
    child_name: str = ""
    canary_path: str = ""


@dataclass
class Alert:
    rule_type: RuleType
    event_id: str
    action: str
    reason: str


class RuleStore:
    """Thread-safe in-memory store for fast-path detection rules."""

    def __init__(self, *rules: Rule) -> None:
        self._lock = threading.RLock()
        self._rules: list[Rule] = list(rules)

    def rules(self) -> list[Rule]:
        with self._lock:
            return list(self._rules)

    def add(self, rule: Rule) -> None:
        with self._lock:
            self._rules.append(rule)
