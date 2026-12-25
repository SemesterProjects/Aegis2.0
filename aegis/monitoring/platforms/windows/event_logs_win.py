"""Windows adapter for Scanner 11: Filtered Windows Event Log Scanner.

Queries only security-relevant Event IDs within a bounded lookback window
(default 24 hours, capped per log) across:
- Security (auth, account/privilege changes, process creation, log clear)
- System (service install, startup/shutdown, log clear)
- Microsoft-Windows-Windows Defender/Operational
- Microsoft-Windows-Windows Firewall With Advanced Security/Firewall
"""

from __future__ import annotations

from typing import Any

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.event_logs import EventLogRecord, EventLogsData

logger = get_logger("windows.event_logs")


class WindowsEventLogProvider:
    """Collects filtered Windows Event Log records via Get-WinEvent."""

    source_os = "windows"

    def __init__(self, lookback_hours: int = 24, max_events_per_log: int = 50) -> None:
        self.lookback_hours = max(1, lookback_hours)
        self.max_events_per_log = max(1, max_events_per_log)

    def collect(self) -> EventLogsData:
        script = f"""
$since = (Get-Date).AddHours(-{self.lookback_hours})
$maxPerLog = {self.max_events_per_log}
$specs = @(
    @{{ LogName = 'Security'; Ids = @(4624,4625,4720,4722,4732,4672,4688,1102) }},
    @{{ LogName = 'System'; Ids = @(7045,6005,6006,6008,1074,104) }},
    @{{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1116,1117,5001,5007) }},
    @{{ LogName = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Ids = @(2004,2005,2006,2033) }}
)
$events = @()
$warnings = @()
$queried = @()
foreach ($spec in $specs) {{
    $log = $spec.LogName
    $queried += $log
    try {{
        $found = Get-WinEvent -FilterHashtable @{{ LogName = $log; ID = $spec.Ids; StartTime = $since }} -MaxEvents $maxPerLog -ErrorAction Stop
        foreach ($e in $found) {{
            $msg = if ($e.Message) {{ ($e.Message -replace '\\s+', ' ').Trim() }} else {{ '' }}
            if ($msg.Length -gt 400) {{ $msg = $msg.Substring(0, 400) + '...' }}
            $events += [PSCustomObject]@{{
                event_id      = [int]$e.Id
                provider      = [string]$e.ProviderName
                timestamp_utc = $e.TimeCreated.ToUniversalTime().ToString('o')
                severity      = [string]$e.LevelDisplayName
                log_name      = [string]$e.LogName
                message       = $msg
            }}
        }}
    }} catch {{
        $err = $_.Exception.Message
        if ($err -notmatch 'No events were found') {{
            $warnings += ($log + ': ' + $err)
        }}
    }}
}}
[PSCustomObject]@{{
    logs_queried = $queried
    events       = $events
    warnings     = $warnings
}} | ConvertTo-Json -Depth 5 -Compress
"""
        raw = run_powershell_json(
            script,
            operation="Windows Event Log query",
            timeout=30.0,
        )
        if not isinstance(raw, dict):
            raw = {}

        warnings = [str(w) for w in (raw.get("warnings") or []) if w]
        logs_queried = [str(x) for x in (raw.get("logs_queried") or []) if x]
        events: list[EventLogRecord] = []
        for item in raw.get("events") or []:
            if not isinstance(item, dict):
                continue
            msg = redact_sensitive_arguments(str(item.get("message") or ""))
            events.append(
                EventLogRecord(
                    event_id=int(item.get("event_id") or 0),
                    provider=str(item.get("provider") or ""),
                    timestamp_utc=str(item.get("timestamp_utc") or ""),
                    severity=str(item.get("severity") or ""),
                    log_name=str(item.get("log_name") or ""),
                    message=msg,
                    structured_data={"event_id": int(item.get("event_id") or 0)},
                )
            )

        return EventLogsData(
            lookback_hours=self.lookback_hours,
            logs_queried=logs_queried,
            events=events,
            total_events=len(events),
            warnings=warnings,
        )
