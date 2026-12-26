"""Real gRPC/TLS streaming client using generated Protobuf stubs + test mock.

Requires `grpcio` and `protobuf` for `GRPCClient`, `dial_tls()`, and `dial_insecure()`.
"""

from __future__ import annotations

import json
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field

from aegis.uem import Event


def _to_proto_envelope(event: Event, pb2):
    ts = event.timestamp_utc
    ts_str = ts.isoformat().replace("+00:00", "Z") if ts is not None else ""
    host_json = json.dumps(event.host.to_dict()) if event.host is not None else "{}"
    cat = (
        event.event_category.value
        if hasattr(event.event_category, "value")
        else str(event.event_category)
    )
    return pb2.UEMEnvelope(
        schema=event.schema,
        event_id=event.event_id,
        timestamp_utc=ts_str,
        agent_id=event.agent_id,
        tenant_id=event.tenant_id,
        host_json=host_json,
        event_type=event.event_type,
        event_category=cat,
        severity_score=int(event.severity_score),
        payload_json=event.payload_bytes(),
    )


class GRPCClient:
    """gRPC streaming client calling `AegisTransport.StreamEvents` with Ack verification."""

    IS_MOCK = False

    def __init__(
        self,
        channel: object | None,
        *,
        timeout: float = 10.0,
        auth_token: str | None = None,
    ) -> None:
        self._channel = channel
        self.timeout = max(0.5, float(timeout))
        self.auth_token = auth_token
        self.last_acked_ids: list[str] = []

    def send(self, events: list[Event]) -> None:
        if self._channel is None:
            raise RuntimeError("gRPC client is closed")
        if not events:
            return

        from aegis.transport.proto import aegis_pb2, aegis_pb2_grpc

        stub = aegis_pb2_grpc.AegisTransportStub(self._channel)
        batch = aegis_pb2.EventBatch(  # type: ignore[attr-defined]
            events=[_to_proto_envelope(evt, aegis_pb2) for evt in events]
        )
        metadata = (
            [("authorization", f"Bearer {self.auth_token}")]
            if self.auth_token
            else None
        )
        acked: set[str] = set()
        responses = stub.StreamEvents(
            iter([batch]),
            timeout=self.timeout,
            metadata=metadata,
        )
        for ack in responses:
            acked.update(ack.event_ids)

        expected = {evt.event_id for evt in events}
        missing = expected - acked
        if missing:
            raise RuntimeError(
                f"gRPC server failed to acknowledge {len(missing)} event(s)"
            )
        self.last_acked_ids = list(acked)

    def close(self) -> None:
        if self._channel is None:
            return
        close_fn = getattr(self._channel, "close", None)
        if callable(close_fn):
            close_fn()
        self._channel = None


def dial_tls(
    address: str,
    server_name: str = "",
    tls_context: ssl.SSLContext | None = None,
    root_certificates: bytes | None = None,
    *,
    timeout: float = 10.0,
    auth_token: str | None = None,
) -> GRPCClient:
    """Open a TLS-secured gRPC channel using optional grpcio dependency."""
    try:
        import grpc
    except ImportError as exc:
        raise ImportError(
            "grpcio is required for dial_tls(); install with `pip install 'aegis[grpc]'`"
        ) from exc

    if tls_context is None:
        tls_context = ssl.create_default_context()
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_3
    elif tls_context.minimum_version < ssl.TLSVersion.TLSv1_3:
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_3

    credentials = grpc.ssl_channel_credentials(root_certificates=root_certificates)
    options = []
    if server_name:
        options.append(("grpc.ssl_target_name_override", server_name))
    channel = grpc.secure_channel(address, credentials, options=options)
    return GRPCClient(channel, timeout=timeout, auth_token=auth_token)


def dial_insecure(
    address: str,
    *,
    timeout: float = 10.0,
    auth_token: str | None = None,
) -> GRPCClient:
    """Open a local loopback insecure gRPC channel (for local testing only)."""
    import grpc

    channel = grpc.insecure_channel(address)
    return GRPCClient(channel, timeout=timeout, auth_token=auth_token)


@dataclass
class MockGRPCClient:
    """DEVELOPMENT / TEST MOCK ONLY — In-memory mock gRPC client."""

    IS_MOCK = True

    connected: bool = False
    events: list[Event] = field(default_factory=list)
    on_send: Callable[[list[Event]], None] | None = None

    def send(self, events: list[Event]) -> None:
        if not self.connected:
            raise ConnectionError("cloud transport disconnected")
        if self.on_send is not None:
            self.on_send(events)
        self.events.extend(events)

    def close(self) -> None:
        self.connected = False


def marshal_uem_event(event: Event) -> bytes:
    """Serialize a UEM event to UTF-8 JSON bytes."""
    return event.to_json().encode("utf-8")
