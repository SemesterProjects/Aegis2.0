"""Windows adapter for Scanner 2: User and Account Scanner.

Collects:
- Active user sessions via `psutil.users()`.
- Local user accounts, SIDs, enabled status, group memberships, and
  Administrator privileges via read-only PowerShell/CIM queries.

Privacy guarantee: Never collects passwords or password hashes.
"""

from __future__ import annotations

import re
import subprocess
from datetime import UTC, datetime

import psutil

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.base import PermissionDeniedError
from aegis.monitoring.scanners.user_accounts import (
    AccountLockoutPolicy,
    ActiveSession,
    UserAccount,
    UserAccountsData,
)

logger = get_logger("windows.user_accounts")

_WINDOWS_ACCOUNTS_SCRIPT = r"""
$adminSids = @{}
try {
    Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object {
        if ($_.SID) { $adminSids[$_.SID.Value] = $true }
    }
} catch {}

$groupMap = @{}
try {
    Get-LocalGroup -ErrorAction Stop | ForEach-Object {
        $gName = $_.Name
        try {
            Get-LocalGroupMember -Group $gName -ErrorAction Stop | ForEach-Object {
                if ($_.SID) {
                    $sidStr = $_.SID.Value
                    if (-not $groupMap.ContainsKey($sidStr)) { $groupMap[$sidStr] = @() }
                    $groupMap[$sidStr] += $gName
                }
            }
        } catch {}
    }
} catch {}

$accounts = @(
    Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop | ForEach-Object {
        $sid = [string]$_.SID
        $groups = @()
        if ($groupMap.ContainsKey($sid)) { $groups = @($groupMap[$sid]) }
        $isAdmin = $adminSids.ContainsKey($sid) -or ($groups -contains 'Administrators')
        [PSCustomObject]@{
            username          = $_.Name
            user_id           = $sid
            enabled           = (-not [bool]$_.Disabled)
            is_admin          = [bool]$isAdmin
            groups            = $groups
            domain            = $_.Domain
            full_name         = [string]$_.FullName
            description       = [string]$_.Description
            password_required = [bool]$_.PasswordRequired
            lockout           = [bool]$_.Lockout
        }
    }
)
@($accounts) | ConvertTo-Json -Depth 5 -Compress
"""


class WindowsUserAccountProvider:
    """Collects Windows local user accounts and active logon sessions."""

    source_os = "windows"

    def collect(self) -> UserAccountsData:
        warnings: list[str] = []
        active_sessions = self._collect_active_sessions(warnings)

        raw_accounts = run_powershell_json(
            _WINDOWS_ACCOUNTS_SCRIPT,
            operation="Windows local accounts query",
            timeout=30.0,
        )
        if isinstance(raw_accounts, dict):
            raw_accounts = [raw_accounts]
        elif not isinstance(raw_accounts, list):
            raw_accounts = []

        accounts: list[UserAccount] = []
        for item in raw_accounts:
            if not isinstance(item, dict):
                continue
            accounts.append(
                UserAccount(
                    username=str(item.get("username") or ""),
                    user_id=str(item.get("user_id") or ""),
                    enabled=bool(item.get("enabled", False)),
                    is_admin=bool(item.get("is_admin", False)),
                    groups=[str(g) for g in (item.get("groups") or []) if g],
                    domain=str(item.get("domain") or ""),
                    full_name=str(item.get("full_name") or ""),
                    description=str(item.get("description") or ""),
                    password_required=item.get("password_required"),
                    lockout=item.get("lockout"),
                )
            )

        enabled_count = sum(1 for a in accounts if a.enabled)
        admin_count = sum(1 for a in accounts if a.is_admin)
        lockout_policy = self._collect_lockout_policy(warnings)

        return UserAccountsData(
            accounts=accounts,
            active_sessions=active_sessions,
            lockout_policy=lockout_policy,
            total_accounts=len(accounts),
            enabled_accounts=enabled_count,
            admin_accounts=admin_count,
            warnings=warnings,
        )

    def _collect_lockout_policy(self, warnings: list[str]) -> AccountLockoutPolicy | None:
        try:
            proc = subprocess.run(
                ["net", "accounts"],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            if proc.returncode != 0:
                warnings.append("Account lockout policy unavailable")
                return None
            out = proc.stdout or ""
            thresh_m = re.search(r"Lockout threshold:\s*(.+)", out, re.IGNORECASE)
            dur_m = re.search(r"Lockout duration \(minutes\):\s*(.+)", out, re.IGNORECASE)
            win_m = re.search(
                r"Lockout observation window \(minutes\):\s*(.+)", out, re.IGNORECASE
            )
            return AccountLockoutPolicy(
                threshold=thresh_m.group(1).strip() if thresh_m else "",
                duration_minutes=dur_m.group(1).strip() if dur_m else "",
                observation_window_minutes=win_m.group(1).strip() if win_m else "",
            )
        except Exception as exc:
            warnings.append(f"Account lockout policy unavailable: {exc}")
            return None

    def _collect_active_sessions(self, warnings: list[str]) -> list[ActiveSession]:
        sessions: list[ActiveSession] = []
        try:
            for user in psutil.users():
                started = ""
                if getattr(user, "started", None):
                    started = (
                        datetime.fromtimestamp(user.started, tz=UTC)
                        .isoformat()
                        .replace("+00:00", "Z")
                    )
                sessions.append(
                    ActiveSession(
                        username=str(user.name or ""),
                        terminal=str(user.terminal or ""),
                        host=str(user.host or ""),
                        started_at_utc=started,
                        pid=getattr(user, "pid", None),
                    )
                )
        except PermissionError as exc:
            raise PermissionDeniedError("active sessions query", exc) from exc
        except Exception as exc:
            logger.warning("Active sessions unavailable: %s", exc)
            warnings.append(f"Active sessions unavailable: {exc}")
        return sessions
