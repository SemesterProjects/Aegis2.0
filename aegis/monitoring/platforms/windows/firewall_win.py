"""Windows adapter for Scanner 7: Windows Defender Firewall Scanner."""

from __future__ import annotations

from typing import Any

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.firewall import (
    FirewallData,
    FirewallProfile,
    FirewallRule,
    is_rule_overly_broad,
)

logger = get_logger("windows.firewall")

_FIREWALL_SCRIPT = r"""
$profiles = @(
    Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        [PSCustomObject]@{
            name                    = [string]$_.Name
            enabled                 = [bool]$_.Enabled
            default_inbound_action  = [string]$_.DefaultInboundAction
            default_outbound_action = [string]$_.DefaultOutboundAction
            log_file_name           = [string]$_.LogFileName
            log_max_size_kb         = [int]$_.LogMaxSizeKilobytes
            log_allowed             = [bool]($_.LogAllowed -eq 'True')
            log_blocked             = [bool]($_.LogBlocked -eq 'True')
        }
    }
)

$portMap = @{}
try {
    Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetFirewallPortFilter -ErrorAction Stop | ForEach-Object {
        $portMap[[string]$_.InstanceID] = $_
    }
} catch {}

$appMap = @{}
try {
    Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetFirewallApplicationFilter -ErrorAction Stop | ForEach-Object {
        $appMap[[string]$_.InstanceID] = $_
    }
} catch {}

$addrMap = @{}
try {
    Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetFirewallAddressFilter -ErrorAction Stop | ForEach-Object {
        $addrMap[[string]$_.InstanceID] = $_
    }
} catch {}

$rules = @(
    Get-NetFirewallRule -ErrorAction Stop | Select-Object -First 400 | ForEach-Object {
        $id = [string]$_.Name
        $pf = $portMap[$id]
        $af = $appMap[$id]
        $adf = $addrMap[$id]
        [PSCustomObject]@{
            name           = $id
            display_name   = [string]$_.DisplayName
            direction      = [string]$_.Direction
            action         = [string]$_.Action
            enabled        = ($_.Enabled -eq 'True')
            profile        = [string]$_.Profile
            program        = if ($af) { [string]$af.Program } else { '' }
            protocol       = if ($pf) { [string]$pf.Protocol } else { '' }
            local_port     = if ($pf) { ($pf.LocalPort -join ',') } else { '' }
            remote_port    = if ($pf) { ($pf.RemotePort -join ',') } else { '' }
            remote_address = if ($adf) { ($adf.RemoteAddress -join ',') } else { '' }
        }
    }
)

[PSCustomObject]@{
    profiles = $profiles
    rules    = $rules
} | ConvertTo-Json -Depth 5 -Compress
"""


class WindowsFirewallProvider:
    """Collects Windows Defender Firewall profiles, logging config, and rules."""

    source_os = "windows"

    def collect(self) -> FirewallData:
        warnings: list[str] = []
        raw = run_powershell_json(
            _FIREWALL_SCRIPT,
            operation="Windows Firewall query",
            timeout=30.0,
        )
        if not isinstance(raw, dict):
            raw = {}

        profiles: list[FirewallProfile] = []
        for item in raw.get("profiles") or []:
            if not isinstance(item, dict):
                continue
            profiles.append(
                FirewallProfile(
                    name=str(item.get("name") or ""),
                    enabled=item.get("enabled"),
                    default_inbound_action=str(item.get("default_inbound_action") or ""),
                    default_outbound_action=str(item.get("default_outbound_action") or ""),
                    log_file_name=str(item.get("log_file_name") or ""),
                    log_max_size_kb=item.get("log_max_size_kb"),
                    log_allowed=item.get("log_allowed"),
                    log_blocked=item.get("log_blocked"),
                )
            )

        rules: list[FirewallRule] = []
        for item in raw.get("rules") or []:
            if not isinstance(item, dict):
                continue
            rule = FirewallRule(
                name=str(item.get("name") or ""),
                display_name=str(item.get("display_name") or ""),
                direction=str(item.get("direction") or ""),
                action=str(item.get("action") or ""),
                enabled=bool(item.get("enabled", False)),
                profile=str(item.get("profile") or ""),
                program=str(item.get("program") or ""),
                protocol=str(item.get("protocol") or ""),
                local_port=str(item.get("local_port") or ""),
                remote_port=str(item.get("remote_port") or ""),
                remote_address=str(item.get("remote_address") or ""),
            )
            rule.is_overly_broad = is_rule_overly_broad(rule)
            rules.append(rule)

        enabled_states = [p.enabled for p in profiles if p.enabled is not None]
        firewall_enabled: bool | None = any(enabled_states) if enabled_states else None
        enabled_count = sum(1 for r in rules if r.enabled)
        disabled_count = sum(1 for r in rules if not r.enabled)
        broad_count = sum(1 for r in rules if r.is_overly_broad)

        return FirewallData(
            firewall_enabled=firewall_enabled,
            profiles=profiles,
            rules=rules,
            total_rules=len(rules),
            enabled_rules=enabled_count,
            disabled_rules=disabled_count,
            overly_broad_rules=broad_count,
            warnings=warnings,
        )
