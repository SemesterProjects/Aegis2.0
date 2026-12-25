"""Unit tests for Scanner 7: Firewall Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.firewall import (
    FirewallData,
    FirewallProfile,
    FirewallRule,
    FirewallScanner,
    is_rule_overly_broad,
)


@dataclass
class FakeFirewallProvider:
    data: FirewallData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> FirewallData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def test_is_rule_overly_broad() -> None:
    broad = FirewallRule(
        name="allow-all",
        direction="Inbound",
        action="Allow",
        enabled=True,
        local_port="*",
        remote_address="Any",
    )
    scoped = FirewallRule(
        name="https-only",
        direction="Inbound",
        action="Allow",
        enabled=True,
        local_port="443",
        remote_address="10.0.0.0/8",
    )
    assert is_rule_overly_broad(broad) is True
    assert is_rule_overly_broad(scoped) is False


def test_firewall_scanner_ok_empty_partial_permission_and_timeout() -> None:
    data = FirewallData(
        firewall_enabled=True,
        profiles=[FirewallProfile(name="Domain", enabled=True)],
        rules=[
            FirewallRule(
                name="r1",
                display_name="Broad Allow",
                direction="Inbound",
                action="Allow",
                enabled=True,
                local_port="Any",
                remote_address="*",
            )
        ],
        total_rules=1,
        enabled_rules=1,
        disabled_rules=0,
    )
    res = FirewallScanner(FakeFirewallProvider(data=data)).scan()
    assert res.status == ScanStatus.OK
    assert res.data["overly_broad_rules"] == 1
    assert json.loads(json.dumps(res.to_dict()))["status"] == "OK"

    empty = FirewallScanner(FakeFirewallProvider(data=FirewallData())).scan()
    assert empty.status == ScanStatus.OK
    assert empty.data["total_rules"] == 0

    partial = FirewallScanner(
        FakeFirewallProvider(data=FirewallData(warnings=["Rule filter unavailable"]))
    ).scan()
    assert partial.status == ScanStatus.PARTIAL

    denied = FirewallScanner(
        FakeFirewallProvider(error=PermissionDeniedError("Firewall", "Access is denied"))
    ).scan()
    assert denied.status == ScanStatus.PERMISSION_DENIED

    timed_out = FirewallScanner(
        FakeFirewallProvider(error=TimeoutError("Windows Firewall query timed out"))
    ).scan()
    assert timed_out.status == ScanStatus.UNAVAILABLE
