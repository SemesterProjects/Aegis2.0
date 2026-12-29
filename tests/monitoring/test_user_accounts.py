"""Unit tests for Scanner 2: User and Account Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.user_accounts import (
    AccountLockoutPolicy,
    ActiveSession,
    UserAccount,
    UserAccountsData,
    UserAccountScanner,
)


@dataclass
class FakeUserAccountProvider:
    data: UserAccountsData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> UserAccountsData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> UserAccountsData:
    accounts = [
        UserAccount(
            username="Admin",
            user_id="S-1-5-21-1000-1001",
            enabled=True,
            is_admin=True,
            groups=["Administrators", "Users"],
            domain="WORKSTATION",
            full_name="Admin User",
            password_required=True,
            lockout=False,
        ),
        UserAccount(
            username="Guest",
            user_id="S-1-5-21-1000-501",
            enabled=False,
            is_admin=False,
            groups=["Guests"],
            domain="WORKSTATION",
            password_required=False,
            lockout=False,
        ),
    ]
    sessions = [
        ActiveSession(
            username="Admin",
            terminal="Console",
            host="localhost",
            started_at_utc="2026-12-24T16:26:08Z",
            pid=None,
        )
    ]
    return UserAccountsData(
        accounts=accounts,
        active_sessions=sessions,
        lockout_policy=AccountLockoutPolicy(
            threshold="5",
            duration_minutes="30",
            observation_window_minutes="30",
        ),
        total_accounts=len(accounts),
        enabled_accounts=1,
        admin_accounts=1,
        warnings=warnings or [],
    )


def test_user_account_scanner_ok_and_no_passwords() -> None:
    scanner = UserAccountScanner(FakeUserAccountProvider(data=_sample_data()))
    result = scanner.scan()

    assert result.scanner_name == "user_account_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.data["total_accounts"] == 2
    assert result.data["enabled_accounts"] == 1
    assert result.data["admin_accounts"] == 1
    assert len(result.data["active_sessions"]) == 1
    assert result.data["accounts"][0]["is_admin"] is True
    assert result.data["lockout_policy"]["threshold"] == "5"
    assert result.data["lockout_policy"]["duration_minutes"] == "30"

    # Ensure JSON serializability and verify no password/hash keys leak
    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    for account in decoded["data"]["accounts"]:
        assert "password" not in account
        assert "password_hash" not in account
        assert "ntlm" not in account


def test_user_account_scanner_partial_with_warnings() -> None:
    provider = FakeUserAccountProvider(
        data=_sample_data(warnings=["Active sessions unavailable: access denied"])
    )
    result = UserAccountScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"
    assert len(result.warnings) == 1


def test_user_account_scanner_permission_denied() -> None:
    provider = FakeUserAccountProvider(
        error=PermissionDeniedError("Local accounts query", "Access is denied")
    )
    result = UserAccountScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"
    assert "Access is denied" in (result.error or "")


def test_user_account_scanner_unavailable_on_error() -> None:
    provider = FakeUserAccountProvider(error=RuntimeError("CIM unavailable"))
    result = UserAccountScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"
    assert "CIM unavailable" in (result.error or "")
