import time

from aegis.engine import DualPathEngine, FastPath, Rule, RuleStore, RuleType, SlowPath
from aegis.uem import Architecture, Event, EventCategory, Host, OSType, new_event


class MockSlowTransport:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def send(self, events: list[Event]) -> None:
        self.events.extend(events)


def _test_event(payload) -> Event:
    return new_event(
        "agent-1",
        "tenant-1",
        "PROCESS_START",
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(
            hostname="host",
            os_type=OSType.WINDOWS,
            os_version="11",
            architecture=Architecture.X64,
        ),
        payload,
    )


def test_fast_path_known_hash_is_under_one_millisecond() -> None:
    store = RuleStore(Rule(type=RuleType.KNOWN_BAD_HASH, hash="bad123"))
    fast = FastPath(store)
    event = _test_event({"sha256": "BAD123", "name": "malware.exe"})

    start = time.perf_counter()
    alerts = fast.evaluate(event)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 1.0
    assert len(alerts) == 1
    assert alerts[0].action == "INTERCEPT_ALERT"


def test_fast_path_lineage_and_canary() -> None:
    store = RuleStore(
        Rule(
            type=RuleType.SUSPICIOUS_PARENT_CHILD,
            parent_name="winword.exe",
            child_name="powershell.exe",
        ),
        Rule(
            type=RuleType.CANARY_MODIFY,
            canary_path=r"C:\Windows\Canary\aegis.decoy",
        ),
    )
    fast = FastPath(store)

    lineage = _test_event({"name": "powershell.exe", "parent": "winword.exe"})
    assert len(fast.evaluate(lineage)) == 1

    canary = _test_event({"path": r"C:\Windows\Canary\aegis.decoy", "is_canary": True})
    assert len(fast.evaluate(canary)) == 1


def test_slow_path_batches_asynchronously() -> None:
    transport = MockSlowTransport()
    slow = SlowPath(transport, queue_size=100, max_batch=10, flush_rate=0.005)
    engine = DualPathEngine(FastPath(RuleStore()), slow)
    engine.start()
    try:
        alerts, queued = engine.process(_test_event({"pid": 10}))
        assert not alerts
        assert queued
        time.sleep(0.03)
    finally:
        engine.stop()
    assert len(transport.events) == 1


def test_uem_payload_serialization() -> None:
    event = _test_event({"process": {"pid": 10}})
    encoded = event.to_json()
    assert len(encoded) > 0
