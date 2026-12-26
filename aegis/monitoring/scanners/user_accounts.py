"""Scanner 2: OS-independent User and Account Scanner and data models."""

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

logger = get_logger("scanners.user_accounts")


@dataclass
class UserAccount:
    """Normalized local user account metadata (never includes passwords/hashes)."""

    username: str = ""
    user_id: str = ""
    enabled: bool = False
    is_admin: bool = False
    groups: list[str] = field(default_factory=list)
    domain: str = ""
    full_name: str = ""
    description: str = ""
    password_required: bool | None = None
    lockout: bool | None = None


@dataclass
class ActiveSession:
    """Currently active user logon session on the endpoint."""

    username: str = ""
    terminal: str = ""
    host: str = ""
    started_at_utc: str = ""
    pid: int | None = None


@dataclass
class AccountLockoutPolicy:
    """System-wide account lockout policy thresholds."""

    threshold: str = ""
    duration_minutes: str = ""
    observation_window_minutes: str = ""


@dataclass
class UserAccountsData:
    """Combined user account inventory, lockout policy, and active session snapshot."""

    accounts: list[UserAccount] = field(default_factory=list)
    active_sessions: list[ActiveSession] = field(default_factory=list)
    lockout_policy: AccountLockoutPolicy | None = None
    total_accounts: int = 0
    enabled_accounts: int = 0
    admin_accounts: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class UserAccountProvider(Protocol):
    """Platform adapter contract for collecting local accounts and active sessions."""

    source_os: str

    def collect(self) -> UserAccountsData: ...


class UserAccountScanner:
    """Scanner 2: Collects local user accounts, admin membership, and active sessions."""

    name = "user_account_scanner"

    def __init__(self, provider: UserAccountProvider) -> None:
        self.provider = provider
        self.source_os = provider.source_os

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (accounts=%d, sessions=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_accounts,
                len(data.active_sessions),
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
