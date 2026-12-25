"""Scanner 7: OS-independent Firewall Scanner and data models."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import (
    PermissionDeniedError,
    ScanResult,
    ScanStatus,
    utc_now_iso,
)

logger = get_logger("scanners.firewall")

_BROAD_ADDRESSES = {"*", "any", "0.0.0.0/0", "::/0", "0.0.0.0-255.255.255.255"}
_BROAD_PORTS = {"*", "any", ""}


def is_rule_overly_broad(rule: FirewallRule) -> bool:
    """Return True if an enabled Allow rule exposes broad inbound/any-address access."""
    if not rule.enabled:
        return False
    if rule.action.lower() != "allow":
        return False
    if rule.direction.lower() != "inbound":
        return False
    remote_norm = (rule.remote_address or "*").strip().lower()
    port_norm = (rule.local_port or "*").strip().lower()
    return remote_norm in _BROAD_ADDRESSES and port_norm in _BROAD_PORTS


@dataclass
class FirewallProfile:
    name: str = ""
    enabled: bool | None = None
    default_inbound_action: str = ""
    default_outbound_action: str = ""
    log_file_name: str = ""
    log_max_size_kb: int | None = None
    log_allowed: bool | None = None
    log_blocked: bool | None = None


@dataclass
class FirewallRule:
    name: str = ""
    display_name: str = ""
    direction: str = ""
    action: str = ""
    enabled: bool = False
    profile: str = ""
    program: str = ""
    protocol: str = ""
    local_port: str = ""
    remote_port: str = ""
    remote_address: str = ""
    is_overly_broad: bool = False


@dataclass
class FirewallData:
    firewall_enabled: bool | None = None
    profiles: list[FirewallProfile] = field(default_factory=list)
    rules: list[FirewallRule] = field(default_factory=list)
    total_rules: int = 0
    enabled_rules: int = 0
    disabled_rules: int = 0
    overly_broad_rules: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class FirewallProvider(Protocol):
    """Platform adapter contract for collecting firewall posture and rules."""

    source_os: str

    def collect(self) -> FirewallData: ...


class FirewallScanner:
    """Scanner 7: Collects host firewall profiles, logging settings, and rules."""

    name = "firewall_scanner"

    def __init__(self, provider: FirewallProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            broad_count = 0
            for rule in data.rules:
                rule.is_overly_broad = is_rule_overly_broad(rule)
                if rule.is_overly_broad:
                    broad_count += 1
            data.overly_broad_rules = broad_count

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (profiles=%d, rules=%d, broad=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                len(data.profiles),
                data.total_rules,
                data.overly_broad_rules,
                len(warnings),
            )
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=status,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                data=data.to_dict(),
                warnings=warnings,
                reason_code=reason_code,
            )
        except PermissionDeniedError as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.warning("%s permission denied: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.PERMISSION_DENIED,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="PERMISSION_DENIED",
            )
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.error("%s failed: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.UNAVAILABLE,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="COLLECTION_UNAVAILABLE",
            )
