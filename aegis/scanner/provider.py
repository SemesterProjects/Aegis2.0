"""Scanner provider protocol."""

from __future__ import annotations

from typing import Protocol

from aegis.scanner.models import (
    LocalAccount,
    NetworkInfo,
    ProcessRecord,
    ScheduledTask,
    SecurityInfo,
    Service,
    StartupEntry,
    SystemInfo,
)


class Provider(Protocol):
    def system_info(self) -> SystemInfo: ...

    def local_accounts(self) -> list[LocalAccount]: ...

    def processes(self) -> list[ProcessRecord]: ...

    def services_and_startup(
        self,
    ) -> tuple[list[Service], list[StartupEntry], list[ScheduledTask]]: ...

    def network(self) -> NetworkInfo: ...

    def security(self) -> SecurityInfo: ...
