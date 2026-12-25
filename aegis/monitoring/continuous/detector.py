"""OS-independent change detector that diffs consecutive InventorySnapshots."""

from __future__ import annotations

from typing import Any

from aegis.monitoring.uem.schema import InventorySnapshot, MonitoringEvent


class ChangeDetector:
    """Compares consecutive snapshots per snapshot_type and emits MonitoringEvents."""

    def __init__(self) -> None:
        self._previous: dict[str, InventorySnapshot] = {}

    def reset(self) -> None:
        self._previous.clear()

    def detect(
        self,
        snapshot: InventorySnapshot,
        *,
        run_id: str = "",
    ) -> list[MonitoringEvent]:
        """Compare `snapshot` against the previous snapshot of the same type."""
        prev = self._previous.get(snapshot.snapshot_type)
        self._previous[snapshot.snapshot_type] = snapshot
        if prev is None:
            return []

        stype = snapshot.snapshot_type
        handlers = {
            "PROCESS_INVENTORY": self._diff_processes,
            "USER_ACCOUNT_INVENTORY": self._diff_users,
            "SERVICES_INVENTORY": self._diff_services,
            "STARTUP_INVENTORY": self._diff_startup,
            "NETWORK_POSTURE": self._diff_network,
            "FIREWALL_POSTURE": self._diff_firewall,
            "SECURITY_POSTURE": self._diff_security,
            "FILE_SYSTEM_INVENTORY": self._diff_filesystem,
            "SCHEDULED_TASKS_INVENTORY": self._diff_scheduled_tasks,
            "EVENT_LOG_INVENTORY": self._diff_event_logs,
            "INSTALLED_SOFTWARE_INVENTORY": self._diff_software,
        }
        handler = handlers.get(stype)
        if handler is None:
            return []
        return handler(prev, snapshot, run_id or snapshot.run_id)

    def _event(
        self,
        snapshot: InventorySnapshot,
        run_id: str,
        event_type: str,
        severity: int,
        data: dict[str, Any],
    ) -> MonitoringEvent:
        evt = MonitoringEvent(
            event_type=event_type,
            source_os=snapshot.source_os,
            source_module="continuous_change_detector",
            severity_score=severity,
            run_id=run_id,
            data=data,
        )
        evt.validate()
        return evt

    def _diff_processes(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_map = {
            (p.get("pid"), p.get("name")): p
            for p in (prev.data.get("processes") or [])
            if isinstance(p, dict)
        }
        curr_map = {
            (p.get("pid"), p.get("name")): p
            for p in (curr.data.get("processes") or [])
            if isinstance(p, dict)
        }
        for key, proc in curr_map.items():
            if key not in prev_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "PROCESS_CREATED",
                        10,
                        {
                            "pid": proc.get("pid"),
                            "ppid": proc.get("ppid"),
                            "name": proc.get("name"),
                            "executable_path": proc.get("executable_path", ""),
                            "command_line": proc.get("command_line", ""),
                            "username": proc.get("username", ""),
                        },
                    )
                )
        for key, proc in prev_map.items():
            if key not in curr_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "PROCESS_TERMINATED",
                        0,
                        {
                            "pid": proc.get("pid"),
                            "name": proc.get("name"),
                        },
                    )
                )
        return events

    def _diff_users(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_map = {
            u.get("username"): u
            for u in (prev.data.get("accounts") or [])
            if isinstance(u, dict) and u.get("username")
        }
        curr_map = {
            u.get("username"): u
            for u in (curr.data.get("accounts") or [])
            if isinstance(u, dict) and u.get("username")
        }
        for name, user in curr_map.items():
            if name not in prev_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "USER_ACCOUNT_ADDED",
                        50,
                        {"username": name, "is_admin": user.get("is_admin", False)},
                    )
                )
            else:
                old = prev_map[name]
                if bool(old.get("is_admin")) != bool(user.get("is_admin")):
                    events.append(
                        self._event(
                            curr,
                            run_id,
                            "USER_PRIVILEGE_CHANGED",
                            75,
                            {
                                "username": name,
                                "was_admin": old.get("is_admin"),
                                "is_admin": user.get("is_admin"),
                            },
                        )
                    )
                elif bool(old.get("enabled")) != bool(user.get("enabled")):
                    events.append(
                        self._event(
                            curr,
                            run_id,
                            "USER_STATUS_CHANGED",
                            25,
                            {
                                "username": name,
                                "was_enabled": old.get("enabled"),
                                "enabled": user.get("enabled"),
                            },
                        )
                    )
        for name in prev_map:
            if name not in curr_map:
                events.append(
                    self._event(curr, run_id, "USER_ACCOUNT_REMOVED", 50, {"username": name})
                )
        return events

    def _diff_services(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_map = {
            s.get("name"): s
            for s in (prev.data.get("services") or [])
            if isinstance(s, dict) and s.get("name")
        }
        curr_map = {
            s.get("name"): s
            for s in (curr.data.get("services") or [])
            if isinstance(s, dict) and s.get("name")
        }
        for name, svc in curr_map.items():
            if name not in prev_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "SERVICE_INSTALLED",
                        50,
                        {
                            "name": name,
                            "executable_path": svc.get("executable_path", ""),
                            "start_type": svc.get("start_type", ""),
                        },
                    )
                )
            else:
                old = prev_map[name]
                if (
                    old.get("executable_path") != svc.get("executable_path")
                    or old.get("start_type") != svc.get("start_type")
                    or old.get("status") != svc.get("status")
                ):
                    events.append(
                        self._event(
                            curr,
                            run_id,
                            "SERVICE_MODIFIED",
                            25,
                            {
                                "name": name,
                                "old_status": old.get("status"),
                                "new_status": svc.get("status"),
                                "old_start_type": old.get("start_type"),
                                "new_start_type": svc.get("start_type"),
                            },
                        )
                    )
        for name in prev_map:
            if name not in curr_map:
                events.append(
                    self._event(curr, run_id, "SERVICE_REMOVED", 25, {"name": name})
                )
        return events

    def _diff_startup(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_map = {
            (e.get("location"), e.get("name")): e
            for e in (prev.data.get("entries") or [])
            if isinstance(e, dict)
        }
        curr_map = {
            (e.get("location"), e.get("name")): e
            for e in (curr.data.get("entries") or [])
            if isinstance(e, dict)
        }
        for key, entry in curr_map.items():
            if key not in prev_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "STARTUP_ENTRY_ADDED",
                        50,
                        {
                            "name": entry.get("name"),
                            "location": entry.get("location"),
                            "command": entry.get("command"),
                        },
                    )
                )
            elif prev_map[key].get("command") != entry.get("command") or prev_map[key].get("enabled") != entry.get("enabled"):
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "STARTUP_ENTRY_MODIFIED",
                        50,
                        {
                            "name": entry.get("name"),
                            "location": entry.get("location"),
                            "command": entry.get("command"),
                            "enabled": entry.get("enabled"),
                        },
                    )
                )
        for key, entry in prev_map.items():
            if key not in curr_map:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "STARTUP_ENTRY_REMOVED",
                        25,
                        {"name": entry.get("name"), "location": entry.get("location")},
                    )
                )
        return events

    def _diff_network(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_ports = {
            (p.get("protocol"), p.get("local_address"), p.get("local_port"))
            for p in (prev.data.get("listening_ports") or [])
            if isinstance(p, dict)
        }
        curr_ports = {
            (p.get("protocol"), p.get("local_address"), p.get("local_port"))
            for p in (curr.data.get("listening_ports") or [])
            if isinstance(p, dict)
        }
        for proto, addr, port in curr_ports - prev_ports:
            events.append(
                self._event(
                    curr,
                    run_id,
                    "LISTENING_PORT_OPENED",
                    25,
                    {"protocol": proto, "local_address": addr, "local_port": port},
                )
            )
        for proto, addr, port in prev_ports - curr_ports:
            events.append(
                self._event(
                    curr,
                    run_id,
                    "LISTENING_PORT_CLOSED",
                    0,
                    {"protocol": proto, "local_address": addr, "local_port": port},
                )
            )
        return events

    def _diff_firewall(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_prof = {
            p.get("name"): p.get("enabled")
            for p in (prev.data.get("profiles") or [])
            if isinstance(p, dict)
        }
        curr_prof = {
            p.get("name"): p.get("enabled")
            for p in (curr.data.get("profiles") or [])
            if isinstance(p, dict)
        }
        for name, enabled in curr_prof.items():
            if name in prev_prof and prev_prof[name] != enabled:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "FIREWALL_PROFILE_CHANGED",
                        75 if enabled is False else 25,
                        {"profile": name, "was_enabled": prev_prof[name], "enabled": enabled},
                    )
                )

        prev_rules = {
            r.get("name"): r
            for r in (prev.data.get("rules") or [])
            if isinstance(r, dict) and r.get("name")
        }
        curr_rules = {
            r.get("name"): r
            for r in (curr.data.get("rules") or [])
            if isinstance(r, dict) and r.get("name")
        }
        for rname, rule in curr_rules.items():
            if rname not in prev_rules:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "FIREWALL_RULE_ADDED",
                        50 if rule.get("is_overly_broad") else 25,
                        {"name": rname, "display_name": rule.get("display_name")},
                    )
                )
        for rname in prev_rules:
            if rname not in curr_rules:
                events.append(
                    self._event(curr, run_id, "FIREWALL_RULE_REMOVED", 25, {"name": rname})
                )
        return events

    def _diff_security(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        old_def = (prev.data.get("defender") or {}).get("realtime_protection")
        new_def = (curr.data.get("defender") or {}).get("realtime_protection")
        if old_def != new_def and new_def is not None:
            events.append(
                self._event(
                    curr,
                    run_id,
                    "SECURITY_CONFIG_CHANGED",
                    75 if new_def is False else 25,
                    {"setting": "defender_realtime_protection", "old": old_def, "new": new_def},
                )
            )
        old_uac = (prev.data.get("uac") or {}).get("level")
        new_uac = (curr.data.get("uac") or {}).get("level")
        if old_uac != new_uac:
            events.append(
                self._event(
                    curr,
                    run_id,
                    "SECURITY_CONFIG_CHANGED",
                    50,
                    {"setting": "uac_level", "old": old_uac, "new": new_uac},
                )
            )
        return events

    def _diff_filesystem(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_files = {
            f.get("path"): f
            for f in (prev.data.get("files") or [])
            if isinstance(f, dict) and f.get("path")
        }
        curr_files = {
            f.get("path"): f
            for f in (curr.data.get("files") or [])
            if isinstance(f, dict) and f.get("path")
        }
        for path, f in curr_files.items():
            if path not in prev_files:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "FILE_CREATED",
                        50 if f.get("is_executable_or_script") else 10,
                        {"path": path, "sha256": f.get("sha256", "")},
                    )
                )
            else:
                old = prev_files[path]
                if (
                    old.get("modified_at_utc") != f.get("modified_at_utc")
                    or old.get("sha256") != f.get("sha256")
                ):
                    events.append(
                        self._event(
                            curr,
                            run_id,
                            "FILE_MODIFIED",
                            50 if f.get("is_executable_or_script") else 10,
                            {"path": path, "sha256": f.get("sha256", "")},
                        )
                    )
        for path in prev_files:
            if path not in curr_files:
                events.append(
                    self._event(curr, run_id, "FILE_DELETED", 10, {"path": path})
                )
        return events

    def _diff_scheduled_tasks(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_tasks = {
            (t.get("path"), t.get("name")): t
            for t in (prev.data.get("tasks") or [])
            if isinstance(t, dict)
        }
        curr_tasks = {
            (t.get("path"), t.get("name")): t
            for t in (curr.data.get("tasks") or [])
            if isinstance(t, dict)
        }
        for key, task in curr_tasks.items():
            if key not in prev_tasks:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "SCHEDULED_TASK_ADDED",
                        50 if task.get("unusual_location") else 25,
                        {"name": task.get("name"), "executable_path": task.get("executable_path")},
                    )
                )
            elif prev_tasks[key].get("executable_path") != task.get("executable_path"):
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "SCHEDULED_TASK_MODIFIED",
                        50,
                        {"name": task.get("name"), "executable_path": task.get("executable_path")},
                    )
                )
        for key, task in prev_tasks.items():
            if key not in curr_tasks:
                events.append(
                    self._event(
                        curr, run_id, "SCHEDULED_TASK_REMOVED", 10, {"name": task.get("name")}
                    )
                )
        return events

    def _diff_event_logs(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        prev_keys = {
            (e.get("log_name"), e.get("event_id"), e.get("timestamp_utc"), e.get("message"))
            for e in (prev.data.get("events") or [])
            if isinstance(e, dict)
        }
        events: list[MonitoringEvent] = []
        for e in curr.data.get("events") or []:
            if not isinstance(e, dict):
                continue
            key = (e.get("log_name"), e.get("event_id"), e.get("timestamp_utc"), e.get("message"))
            if key not in prev_keys:
                eid = int(e.get("event_id") or 0)
                sev = 75 if eid in (104, 1102, 1116, 4720) else 25
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "EVENT_LOG_OBSERVED",
                        sev,
                        {
                            "event_id": eid,
                            "log_name": e.get("log_name"),
                            "provider": e.get("provider"),
                            "timestamp_utc": e.get("timestamp_utc"),
                        },
                    )
                )
        return events

    def _diff_software(
        self, prev: InventorySnapshot, curr: InventorySnapshot, run_id: str
    ) -> list[MonitoringEvent]:
        events: list[MonitoringEvent] = []
        prev_apps = {
            a.get("registry_key") or a.get("name"): a
            for a in (prev.data.get("applications") or [])
            if isinstance(a, dict)
        }
        curr_apps = {
            a.get("registry_key") or a.get("name"): a
            for a in (curr.data.get("applications") or [])
            if isinstance(a, dict)
        }
        for key, app in curr_apps.items():
            if key not in prev_apps:
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "SOFTWARE_INSTALLED",
                        25,
                        {"name": app.get("name"), "version": app.get("version")},
                    )
                )
            elif prev_apps[key].get("version") != app.get("version"):
                events.append(
                    self._event(
                        curr,
                        run_id,
                        "SOFTWARE_UPDATED",
                        10,
                        {
                            "name": app.get("name"),
                            "old_version": prev_apps[key].get("version"),
                            "new_version": app.get("version"),
                        },
                    )
                )
        for key, app in prev_apps.items():
            if key not in curr_apps:
                events.append(
                    self._event(
                        curr, run_id, "SOFTWARE_REMOVED", 10, {"name": app.get("name")}
                    )
                )
        return events
