import queue
import threading
import time
from datetime import datetime, timezone

from aegis.collector import (
    EventNormalizer,
    FileEvent,
    Pipeline,
    ProcessCollector,
    ProcessEvent,
    RawEvent,
    Runtime,
    Severity,
    shannon_entropy,
)
from aegis.uem import Architecture, Event, Host, OSType


class MemoryRing:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[Event] = []

    def append(self, event: Event) -> None:
        with self._lock:
            self.events.append(event)


def _test_host() -> Host:
    return Host(
        hostname="collector-host",
        ip_address="127.0.0.1",
        os_type=OSType.WINDOWS,
        os_version="11",
        architecture=Architecture.X64,
    )


def test_shannon_entropy() -> None:
    random_bytes = bytes([0, 1, 2, 3, 4, 5, 6, 7])
    repeated = b"aaaaaaaaaaaaaaaa"
    assert shannon_entropy(repeated) < shannon_entropy(random_bytes)


def test_process_pipeline_redacts_and_enqueues() -> None:
    ring = MemoryRing()
    pipeline = Pipeline(
        EventNormalizer(agent_id="agent-1", tenant_id="tenant-1", host=_test_host()),
        ring,
    )
    pipeline.process(
        RawEvent(
            type="PROCESS_START",
            timestamp=datetime.now(timezone.utc),
            severity=Severity.LOW,
            payload=ProcessEvent(
                action="START",
                pid=42,
                ppid=1,
                command_line="powershell.exe --password=hunter2 -Token secret",
            ),
        )
    )
    assert len(ring.events) == 1
    payload = ring.events[0].payload_dict()
    assert payload["data"]["command_line"] == "powershell.exe --password=[REDACTED] -Token [REDACTED]"


def test_file_pipeline_rejects_out_of_scope_and_attack_is_not_enqueued() -> None:
    ring = MemoryRing()
    pipeline = Pipeline(
        EventNormalizer(agent_id="agent-1", tenant_id="tenant-1", host=_test_host()),
        ring,
    )
    pipeline.process(
        RawEvent(
            type="FILE_MODIFY",
            severity=Severity.BENIGN,
            payload=FileEvent(path=r"C:\Users\alice\Documents\private.docx", entropy_score=1.0),
        )
    )
    assert len(ring.events) == 0

    pipeline.process(
        RawEvent(
            type="FILE_MODIFY",
            severity=Severity.CRITICAL,
            payload=FileEvent(
                path=r"C:\Windows\Temp\encrypted.bin",
                entropy_score=7.98,
                is_canary=True,
            ),
        )
    )
    assert len(ring.events) == 0


def test_collector_throughput_and_cancellation() -> None:
    stream: queue.Queue[ProcessEvent | None] = queue.Queue()
    for i in range(1000):
        stream.put(ProcessEvent(action="START", pid=i + 1, ppid=1))
    stream.put(None)

    ring = MemoryRing()
    pipeline = Pipeline(
        EventNormalizer(agent_id="agent-1", tenant_id="tenant-1", host=_test_host()),
        ring,
    )
    collector = ProcessCollector(events=stream)
    runtime = Runtime(pipeline, collector)
    runtime.start()
    deadline = time.monotonic() + 2.0
    while len(ring.events) < 1000 and time.monotonic() < deadline:
        time.sleep(0.01)
    runtime.stop()
    assert len(ring.events) == 1000
