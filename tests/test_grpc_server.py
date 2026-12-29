"""Tests for production-capable AegisTransportServer (TLS + bearer-token auth + reconnect)."""

from __future__ import annotations

import datetime
import ipaddress

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from aegis.transport import (
    AegisTransportServer,
    FallbackTransport,
    ServerConfig,
    dial_insecure,
    dial_tls,
)
from aegis.uem import Architecture, EventCategory, Host, OSType, new_event


class _MemoryRing:
    def __init__(self) -> None:
        self.events = []
        self.delivered: set[str] = set()

    def append(self, event) -> None:
        self.events.append(event)

    def pending(self, limit: int):
        return [e for e in self.events if e.event_id not in self.delivered][:limit]

    def mark_delivered(self, event_id: str) -> None:
        self.delivered.add(event_id)


def _make_event(tag: str):
    return new_event(
        "agent-tls-1",
        "tenant-1",
        "PROCESS_START",
        EventCategory.CONTINUOUS_TELEMETRY,
        Host(
            hostname="host-tls",
            os_type=OSType.WINDOWS,
            os_version="10.0.19045",
            architecture=Architecture.X64,
        ),
        {"tag": tag},
    )


def _generate_self_signed_localhost_cert() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def test_grpc_server_tls_and_bearer_auth_end_to_end() -> None:
    cert_pem, key_pem = _generate_self_signed_localhost_cert()
    server = AegisTransportServer(
        ServerConfig(
            bind_address="127.0.0.1:0",
            auth_token="super-secret-grpc-token",
            tls_cert_chain=cert_pem,
            tls_private_key=key_pem,
        )
    )
    server.start()
    try:
        assert server.uses_tls is True
        addr = f"127.0.0.1:{server.bound_port}"

        # Wrong token rejected with UNAUTHENTICATED
        bad_client = dial_tls(
            addr,
            server_name="localhost",
            root_certificates=cert_pem,
            auth_token="wrong-token",
            timeout=5.0,
        )
        try:
            with pytest.raises(grpc.RpcError) as exc_info:
                bad_client.send([_make_event("should-fail")])
            assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED
        finally:
            bad_client.close()

        # Valid TLS + bearer token accepted and acknowledged
        good_client = dial_tls(
            addr,
            server_name="localhost",
            root_certificates=cert_pem,
            auth_token="super-secret-grpc-token",
            timeout=5.0,
        )
        try:
            evt = _make_event("tls-ok")
            good_client.send([evt])
            assert evt.event_id in good_client.last_acked_ids
            assert len(server.received_events) == 1
            assert server.received_events[0].event_id == evt.event_id
        finally:
            good_client.close()
    finally:
        server.stop()


def test_grpc_server_reconnect_flushes_buffered_events() -> None:
    ring = _MemoryRing()
    # Start a server to reserve a port, stop it, buffer offline, then restart on same port
    s1 = AegisTransportServer(ServerConfig(bind_address="127.0.0.1:0"))
    port = s1.bound_port
    s1.start()
    s1.stop()

    addr = f"127.0.0.1:{port}"
    client = dial_insecure(addr, timeout=2.0)
    fallback = FallbackTransport(client, ring)
    try:
        evt = _make_event("offline-then-flush")
        with pytest.raises(TimeoutError):
            fallback.send([evt])
        assert len(ring.pending(10)) == 1

        s2 = AegisTransportServer(ServerConfig(bind_address=addr))
        s2.start()
        try:
            fallback.flush()
            assert len(ring.pending(10)) == 0
            assert len(s2.received_events) == 1
            assert s2.received_events[0].event_id == evt.event_id
        finally:
            s2.stop()
    finally:
        fallback.close()
