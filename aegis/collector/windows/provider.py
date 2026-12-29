"""ETW/Minifilter provider interfaces and mock event streams for Windows."""

from __future__ import annotations

import queue
from typing import Protocol

from aegis.collector.types import (
    AuthEvent,
    FileEvent,
    NetworkEvent,
    ProcessEvent,
    RegistryEvent,
)


class ETWProvider(Protocol):
    def process_events(self) -> queue.Queue[ProcessEvent | None]: ...

    def network_events(self) -> queue.Queue[NetworkEvent | None]: ...

    def registry_events(self) -> queue.Queue[RegistryEvent | None]: ...

    def auth_events(self) -> queue.Queue[AuthEvent | None]: ...


class MinifilterProvider(Protocol):
    def file_events(self) -> queue.Queue[FileEvent | None]: ...


class MockProvider:
    """DEVELOPMENT / TEST MOCK ONLY — In-memory mock ETW and Minifilter stream provider.

    Live Windows ETW/Minifilter kernel hooks are NOT implemented in Python.
    """

    IS_MOCK = True

    def __init__(self, buffer: int = 0) -> None:
        self.processes: queue.Queue[ProcessEvent | None] = queue.Queue(maxsize=buffer)
        self.networks: queue.Queue[NetworkEvent | None] = queue.Queue(maxsize=buffer)
        self.registry: queue.Queue[RegistryEvent | None] = queue.Queue(maxsize=buffer)
        self.auth: queue.Queue[AuthEvent | None] = queue.Queue(maxsize=buffer)
        self.files: queue.Queue[FileEvent | None] = queue.Queue(maxsize=buffer)

    def process_events(self) -> queue.Queue[ProcessEvent | None]:
        return self.processes

    def network_events(self) -> queue.Queue[NetworkEvent | None]:
        return self.networks

    def registry_events(self) -> queue.Queue[RegistryEvent | None]:
        return self.registry

    def auth_events(self) -> queue.Queue[AuthEvent | None]:
        return self.auth

    def file_events(self) -> queue.Queue[FileEvent | None]:
        return self.files


def new_mock_provider(buffer: int = 0) -> MockProvider:
    return MockProvider(buffer=buffer)
