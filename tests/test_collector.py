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
from aegis.collector.pipeline import DeliveryStatus
from aegis.engine import DualPathEngine, FastPath, Rule, RuleStore, RuleType
from aegis.uem import Architecture, Event, Host, OSType


class MemoryRing:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[Event] = []

    def append(self, event: Event) -> None:
        with self._lock:
            self.events.append(event)

    def pending(self, limit: int) -> list[Event]:
        with self._lock:
            return list(self.events[:limit])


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


def test_file_pipeline_rejects_out_of_scope_and_routes_critical_to_fast_path() -> None:
    ring = MemoryRing()
    canary_path = r"C:\Windows\Temp\encrypted.bin"
    engine = DualPathEngine(
        FastPath(RuleStore(Rule(type=RuleType.CANARY_MODIFY, canary_path=canary_path)))
    )
    pipeline = Pipeline(
        EventNormalizer(agent_id="agent-1", tenant_id="tenant-1", host=_test_host()),
        ring,
        canary_paths=[canary_path],
        fast_path=engine,
    )
    # Out-of-scope personal path is rejected
    out_res = pipeline.process_with_status(
        RawEvent(
            type="FILE_MODIFY",
            severity=Severity.BENIGN,
            payload=FileEvent(path=r"C:\Users\alice\Documents\private.docx", entropy_score=1.0),
        )
    )
    assert out_res.accepted is False
    assert out_res.status == DeliveryStatus.FILTERED_OUT
    assert len(ring.events) == 0

    # Critical severity event MUST NOT be discarded: durably queued + routed to Fast Path
    crit_res = pipeline.process_with_status(
        RawEvent(
            type="FILE_MODIFY",
            severity=Severity.CRITICAL,
            payload=FileEvent(
                path=canary_path,
                entropy_score=7.98,
                is_canary=True,
            ),
        )
    )
    assert crit_res.accepted is True
    assert crit_res.status == DeliveryStatus.FAST_PATH_PROCESSED
    assert crit_res.alerts_count == 1
    assert len(ring.events) == 1


def test_pipeline_medium_severity_fallback_and_backpressure() -> None:
    ring = MemoryRing()
    fallback = MemoryRing()

    class BrokenFastPath:
        def process(self, event: Event):
            raise RuntimeError("fast path crashed")

    pipeline = Pipeline(
        EventNormalizer(agent_id="agent-1", tenant_id="tenant-1", host=_test_host()),
        ring,
        fast_path=BrokenFastPath(),
        fallback_buffer=fallback,
        max_inflight=1,
    )
    med_res = pipeline.process_with_status(
        RawEvent(
            type="REGISTRY_MODIFY",
            severity=Severity.MEDIUM,
            payload={"key_path": r"HKCU\Run", "value_name": "Persist"},
        )
    )
    assert med_res.accepted is True
    assert med_res.status == DeliveryStatus.FALLBACK_QUEUED
    assert len(ring.events) == 1
    assert len(fallback.events) == 1

    # Second event triggers bounded backpressure (max_inflight=1)
    bp_res = pipeline.process_with_status(
        RawEvent(
            type="REGISTRY_MODIFY",
            severity=Severity.HIGH,
            payload={"key_path": r"HKCU\Run", "value_name": "Persist2"},
        )
    )
    assert bp_res.accepted is False
    assert bp_res.status == DeliveryStatus.REJECTED_BACKPRESSURE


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
