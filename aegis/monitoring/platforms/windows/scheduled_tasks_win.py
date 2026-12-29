"""Windows adapter for Scanner 10: Scheduled Tasks Scanner."""

from __future__ import annotations

import os

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.scheduled_tasks import (
    ScheduledTaskInfo,
    ScheduledTasksData,
    is_unusual_task_location,
)

logger = get_logger("windows.scheduled_tasks")

_SCHEDULED_TASKS_SCRIPT = r"""
$tasks = @(
    Get-ScheduledTask -ErrorAction Stop | Select-Object -First 300 | ForEach-Object {
        $t = $_
        $info = $null
        try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch {}
        $exe = ''
        $args = ''
        if ($t.Actions -and $t.Actions.Count -gt 0) {
            $first = $t.Actions | Select-Object -First 1
            $exe = [string]$first.Execute
            $args = [string]$first.Arguments
        }
        $trigs = @()
        if ($t.Triggers) {
            $trigs = @($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task','' })
        }
        $lastRun = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 1900) { $info.LastRunTime.ToUniversalTime().ToString('o') } else { '' }
        $nextRun = if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 1900) { $info.NextRunTime.ToUniversalTime().ToString('o') } else { '' }
        $lastRes = if ($info) { [int]$info.LastTaskResult } else { $null }
        [PSCustomObject]@{
            name              = [string]$t.TaskName
            path              = [string]$t.TaskPath
            description       = [string]$t.Description
            state             = [string]$t.State
            executable_path   = $exe
            arguments         = $args
            triggers          = $trigs
            run_as_account    = [string]$t.Principal.UserId
            last_run_time_utc = $lastRun
            next_run_time_utc = $nextRun
            last_result       = $lastRes
        }
    }
)
@($tasks) | ConvertTo-Json -Depth 5 -Compress
"""


class WindowsScheduledTasksProvider:
    """Collects Windows Task Scheduler entries via PowerShell."""

    source_os = "windows"

    def collect(self) -> ScheduledTasksData:
        warnings: list[str] = []
        raw = run_powershell_json(
            _SCHEDULED_TASKS_SCRIPT,
            operation="Windows scheduled tasks query",
            timeout=30.0,
        )
        if isinstance(raw, dict):
            raw = [raw]
        elif not isinstance(raw, list):
            raw = []

        tasks: list[ScheduledTaskInfo] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            exe_expanded = os.path.expandvars(str(item.get("executable_path") or "").strip())
            trigs = [str(t) for t in (item.get("triggers") or []) if t]
            freq = ", ".join(dict.fromkeys(trigs)) if trigs else ""
            tasks.append(
                ScheduledTaskInfo(
                    name=str(item.get("name") or ""),
                    path=str(item.get("path") or ""),
                    description=str(item.get("description") or ""),
                    state=str(item.get("state") or ""),
                    executable_path=exe_expanded,
                    arguments=redact_sensitive_arguments(str(item.get("arguments") or "")),
                    triggers=trigs,
                    frequency=freq,
                    run_as_account=str(item.get("run_as_account") or ""),
                    last_run_time_utc=str(item.get("last_run_time_utc") or ""),
                    next_run_time_utc=str(item.get("next_run_time_utc") or ""),
                    last_result=item.get("last_result"),
                    unusual_location=is_unusual_task_location(exe_expanded),
                )
            )

        enabled_count = sum(1 for t in tasks if t.state.lower() in ("ready", "running"))
        unusual_count = sum(1 for t in tasks if t.unusual_location)
        return ScheduledTasksData(
            tasks=tasks,
            total_tasks=len(tasks),
            enabled_tasks=enabled_count,
            unusual_location_tasks=unusual_count,
            warnings=warnings,
        )
