"""Read-only baseline inventory scanner modules."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from aegis.agent import redact_sensitive_arguments
from aegis.scanner.provider import Provider
from aegis.scanner.scanner import PermissionDeniedError, Status, build_payload
from aegis.uem import Event, EventCategory, Host, new_event


class ProviderScanner:
    """Adapts a Provider collection callback into a UEM-emitting Scanner."""

    def __init__(
        self,
        name: str,
        event_type: str,
        provider: Provider,
        collect: Callable[[], dict[str, Any]],
        agent_id: str = "",
        tenant_id: str = "",
    ) -> None:
        self._name = name
        self._event_type = event_type
        self.provider = provider
        self._collect = collect
        self.agent_id = agent_id
        self.tenant_id = tenant_id

    def name(self) -> str:
        return self._name

    def event_type(self) -> str:
        return self._event_type

    def scan(self, host: Host) -> Event:
        status = Status.OK
        reason_code = ""
        reason = ""
        try:
            details = self._collect()
        except PermissionDeniedError as exc:
            status = Status.PERMISSION_DENIED
            reason_code = "PERMISSION_DENIED"
            reason = str(exc)
            details = {}
        except Exception as exc:
            status = Status.UNAVAILABLE
            reason_code = "COLLECTION_UNAVAILABLE"
            reason = str(exc)
            details = {}

        payload = build_payload(self._name, status, details, reason_code, reason)
        return new_event(
            self.agent_id,
            self.tenant_id,
            self._event_type,
            EventCategory.BASELINE_INVENTORY,
            host,
            payload,
        )


def new_system_info_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        info = provider.system_info()
        details = info.to_dict()
        if info.secure_boot_enabled is None:
            details["status"] = Status.PARTIAL.value
            details["reason_code"] = "PARTIAL_COLLECTION"
            details["reason"] = "SecureBoot status unavailable"
        return details

    return ProviderScanner("SystemInfoScanner", "SYSTEM_POSTURE", provider, collect)


def new_user_account_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        accounts = provider.local_accounts()
        return {"accounts": [a.to_dict() for a in accounts]}

    return ProviderScanner("UserAccountScanner", "USER_ACCOUNT_INVENTORY", provider, collect)


def new_process_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        processes = provider.processes()
        for proc in processes:
            proc.command_line = redact_sensitive_arguments(proc.command_line)
        return {"processes": [p.to_dict() for p in processes]}

    return ProviderScanner("ProcessScanner", "PROCESS_INVENTORY", provider, collect)


def new_services_and_startup_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        services, startup, tasks = provider.services_and_startup()
        return {
            "services": [s.to_dict() for s in services],
            "startup_entries": [e.to_dict() for e in startup],
            "scheduled_tasks": [t.to_dict() for t in tasks],
        }

    return ProviderScanner("ServicesAndStartupScanner", "STARTUP_INVENTORY", provider, collect)


def new_network_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        return provider.network().to_dict()

    return ProviderScanner("NetworkScanner", "NETWORK_POSTURE", provider, collect)


def new_security_config_scanner(provider: Provider) -> ProviderScanner:
    def collect() -> dict[str, Any]:
        info = provider.security()
        details = info.to_dict()
        if info.defender.status == "PERMISSION_DENIED":
            details["status"] = Status.PERMISSION_DENIED.value
            details["reason_code"] = "PERMISSION_DENIED"
            details["reason"] = "Defender status requires elevated privileges"
        elif info.defender.status == "UNAVAILABLE":
            details["status"] = Status.PARTIAL.value
            details["reason_code"] = "PARTIAL_COLLECTION"
            details["reason"] = "Defender status unavailable"
        return details

    return ProviderScanner("SecurityConfigScanner", "SECURITY_POSTURE", provider, collect)
