from dataclasses import dataclass, field

from aegis.scanner import (
    DefenderStatus,
    LocalAccount,
    NetworkInfo,
    PermissionDeniedError,
    ProcessRecord,
    Runner,
    ScheduledTask,
    SecurityInfo,
    Service,
    StartupEntry,
    SystemInfo,
    new_network_scanner,
    new_process_scanner,
    new_security_config_scanner,
    new_system_info_scanner,
)
from aegis.uem import Architecture, EventCategory, Host, OSType


@dataclass
class FakeProvider:
    system_err: Exception | None = None
    processes_list: list[ProcessRecord] = field(default_factory=list)
    accounts_list: list[LocalAccount] = field(default_factory=list)
    network_err: Exception | None = None
    security_info: SecurityInfo = field(default_factory=SecurityInfo)

    def system_info(self) -> SystemInfo:
        if self.system_err is not None:
            raise self.system_err
        return SystemInfo()

    def local_accounts(self) -> list[LocalAccount]:
        return self.accounts_list

    def processes(self) -> list[ProcessRecord]:
        return self.processes_list

    def services_and_startup(
        self,
    ) -> tuple[list[Service], list[StartupEntry], list[ScheduledTask]]:
        return [], [], []

    def network(self) -> NetworkInfo:
        if self.network_err is not None:
            raise self.network_err
        return NetworkInfo()

    def security(self) -> SecurityInfo:
        return self.security_info


def _test_host() -> Host:
    return Host(
        hostname="test-host",
        ip_address="127.0.0.1",
        os_type=OSType.WINDOWS,
        os_version="10",
        architecture=Architecture.X64,
    )


def test_process_scanner_redacts_command_line_and_normalizes() -> None:
    provider = FakeProvider(
        processes_list=[
            ProcessRecord(
                pid=42,
                ppid=1,
                name="tool.exe",
                path=r"C:\Tools\tool.exe",
                command_line="tool.exe --password=hunter2 --mode=safe",
                sha256="abc123",
            )
        ]
    )
    scanner = new_process_scanner(provider)
    runner = Runner("agent-1", "tenant-1", _test_host(), scanner)
    events, failures = runner.run()
    assert not failures
    assert len(events) == 1
    payload = events[0].payload_dict()
    assert payload["processes"][0]["command_line"] == "tool.exe --password=[REDACTED] --mode=safe"
    assert payload["status"] == "OK"
    assert events[0].event_category == EventCategory.BASELINE_INVENTORY


def test_permission_denied_payload() -> None:
    provider = FakeProvider(
        system_err=PermissionDeniedError("SecureBoot query", "access denied")
    )
    scanner = new_system_info_scanner(provider)
    runner = Runner("agent-1", "tenant-1", _test_host(), scanner)
    events, failures = runner.run()
    assert not failures
    assert len(events) == 1
    payload = events[0].payload_dict()
    assert payload["status"] == "PERMISSION_DENIED"
    assert payload["reason_code"] == "PERMISSION_DENIED"


def test_unavailable_payload() -> None:
    provider = FakeProvider(network_err=RuntimeError("provider unavailable"))
    scanner = new_network_scanner(provider)
    runner = Runner("agent-1", "tenant-1", _test_host(), scanner)
    events, failures = runner.run()
    assert not failures
    payload = events[0].payload_dict()
    assert payload["status"] == "UNAVAILABLE"


def test_security_scanner_reports_defender_permission_denied() -> None:
    provider = FakeProvider(
        security_info=SecurityInfo(
            defender=DefenderStatus(
                status="PERMISSION_DENIED",
                reason_code="PERMISSION_DENIED",
            )
        )
    )
    scanner = new_security_config_scanner(provider)
    runner = Runner("agent-1", "tenant-1", _test_host(), scanner)
    events, failures = runner.run()
    assert not failures
    payload = events[0].payload_dict()
    assert payload["status"] == "PERMISSION_DENIED"
    assert payload["defender"]["status"] == "PERMISSION_DENIED"
