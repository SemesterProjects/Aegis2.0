from aegis.uem import (
    SCHEMA_URL,
    Architecture,
    Event,
    EventCategory,
    Host,
    OSType,
    ValidationError,
    new_event,
)
import pytest


def _test_host() -> Host:
    return Host(
        hostname="workstation-01",
        ip_address="192.168.1.45",
        os_type=OSType.WINDOWS,
        os_version="10.0.19045",
        architecture=Architecture.X64,
    )


def test_new_event_produces_valid_envelope() -> None:
    event = new_event(
        "agt-001",
        "tenant-001",
        "PROCESS_START",
        EventCategory.CONTINUOUS_TELEMETRY,
        _test_host(),
        {"process": {"pid": 4012}},
    )
    assert event.schema == SCHEMA_URL
    assert event.severity_score == 0
    event.validate()

    encoded = event.to_json()
    decoded = Event.from_json(encoded)
    decoded.validate()


@pytest.mark.parametrize(
    "name,mutate",
    [
        ("bad severity low", lambda e: setattr(e, "severity_score", -1)),
        ("bad severity high", lambda e: setattr(e, "severity_score", 101)),
        ("missing agent", lambda e: setattr(e, "agent_id", "")),
        ("missing tenant", lambda e: setattr(e, "tenant_id", "")),
        ("bad OS", lambda e: setattr(e.host, "os_type", "plan9")),
        ("bad payload", lambda e: setattr(e, "payload", b"{")),
    ],
)
def test_event_validate_rejects_invalid_fields(name: str, mutate) -> None:
    event = new_event(
        "agt-001",
        "tenant-001",
        "SYSTEM_POSTURE",
        EventCategory.BASELINE_INVENTORY,
        _test_host(),
        {"secure_boot_enabled": True},
    )
    mutate(event)
    with pytest.raises(ValidationError):
        event.validate()
