"""gRPC/TLS transport contract wrapper and in-memory mock client.

Requires the optional `grpcio` package only when calling `dial_tls()`.
"""

from __future__ import annotations

import ssl
from collections.abc import Callable
from dataclasses import dataclass, field

from aegis.uem import Event


class GRPCClient:
    """Stub TLS 1.3 gRPC client matching the Phase 4 transport contract."""

    def __init__(self, channel: object | None) -> None:
        self._channel = channel

    def send(self, events: list[Event]) -> None:
        if self._channel is None:
            raise RuntimeError("gRPC client is closed")
        # Phase 4 contract stub: live streaming RPC not activated yet.
        _ = events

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
) -> GRPCClient:
    """Open a TLS-secured gRPC channel using optional grpcio dependency."""
    try:
        import grpc  # type: ignore[import-not-found]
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
    return GRPCClient(channel)


@dataclass
class MockGRPCClient:
    """In-memory mock gRPC client for transport unit tests."""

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
