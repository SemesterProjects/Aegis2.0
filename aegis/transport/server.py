"""Real gRPC streaming ingestion server with optional TLS and bearer-token auth."""

from __future__ import annotations

import hmac
import threading
from collections.abc import Callable
from concurrent import futures
from dataclasses import dataclass
from typing import Any

import grpc

from aegis.monitoring.logging_config import get_logger
from aegis.transport.proto import aegis_pb2, aegis_pb2_grpc

logger = get_logger("transport.server")


@dataclass
class ReceivedEnvelope:
    """Decoded UEM envelope accepted by `AegisTransportServer`."""

    event_id: str
    event_type: str
    event_category: str
    agent_id: str
    tenant_id: str
    severity_score: int
    timestamp_utc: str
    payload_json: bytes
    host_json: str


@dataclass
class ServerConfig:
    bind_address: str = "127.0.0.1:0"
    max_workers: int = 4
    auth_token: str | None = None
    tls_cert_chain: bytes | None = None
    tls_private_key: bytes | None = None
    root_ca_certs: bytes | None = None
    require_client_cert: bool = False


class _BearerTokenAuthInterceptor(grpc.ServerInterceptor):
    """Rejects RPCs missing a valid `authorization: Bearer <token>` metadata header."""

    def __init__(self, expected_token: str) -> None:
        self._expected_header = f"Bearer {expected_token}"

    def intercept_service(
        self,
        continuation: Callable[[grpc.HandlerCallDetails], Any],
        handler_call_details: grpc.HandlerCallDetails,
    ) -> Any:
        metadata = dict(handler_call_details.invocation_metadata or [])
        provided = metadata.get("authorization", "")
        if not hmac.compare_digest(str(provided), self._expected_header):
            return grpc.stream_stream_rpc_method_handler(
                lambda _req, ctx: ctx.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "invalid or missing bearer token",
                )
            )
        return continuation(handler_call_details)


class _AegisServicer(aegis_pb2_grpc.AegisTransportServicer):
    def __init__(
        self,
        on_event: Callable[[ReceivedEnvelope], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self.received_events: list[ReceivedEnvelope] = []
        self._on_event = on_event

    def StreamEvents(self, request_iterator: Any, context: Any) -> Any:
        for batch in request_iterator:
            acked_ids: list[str] = []
            for env in batch.events:
                rec = ReceivedEnvelope(
                    event_id=str(env.event_id),
                    event_type=str(env.event_type),
                    event_category=str(env.event_category),
                    agent_id=str(env.agent_id),
                    tenant_id=str(env.tenant_id),
                    severity_score=int(env.severity_score),
                    timestamp_utc=str(env.timestamp_utc),
                    payload_json=bytes(env.payload_json),
                    host_json=str(env.host_json),
                )
                with self._lock:
                    self.received_events.append(rec)
                if self._on_event is not None:
                    self._on_event(rec)
                acked_ids.append(rec.event_id)
            yield aegis_pb2.Ack(event_ids=acked_ids)  # type: ignore[attr-defined]


class AegisTransportServer:
    """Production-capable gRPC streaming server (supports TLS/mTLS + bearer-token auth)."""

    def __init__(
        self,
        config: ServerConfig | None = None,
        *,
        on_event: Callable[[ReceivedEnvelope], None] | None = None,
    ) -> None:
        self.config = config or ServerConfig()
        interceptors: list[grpc.ServerInterceptor] = []
        if self.config.auth_token:
            interceptors.append(_BearerTokenAuthInterceptor(self.config.auth_token))
        self._server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=max(1, self.config.max_workers)),
            interceptors=interceptors,
        )
        self._servicer = _AegisServicer(on_event=on_event)
        aegis_pb2_grpc.add_AegisTransportServicer_to_server(self._servicer, self._server)

        if self.config.tls_cert_chain and self.config.tls_private_key:
            creds = grpc.ssl_server_credentials(
                [(self.config.tls_private_key, self.config.tls_cert_chain)],
                root_certificates=self.config.root_ca_certs,
                require_client_auth=self.config.require_client_cert,
            )
            self.bound_port = self._server.add_secure_port(self.config.bind_address, creds)
            self.uses_tls = True
        else:
            self.bound_port = self._server.add_insecure_port(self.config.bind_address)
            self.uses_tls = False

    @property
    def received_events(self) -> list[ReceivedEnvelope]:
        return list(self._servicer.received_events)

    def start(self) -> None:
        self._server.start()
        logger.info(
            "AegisTransportServer started on port %d (tls=%s, auth=%s)",
            self.bound_port,
            self.uses_tls,
            bool(self.config.auth_token),
        )

    def stop(self, grace: float = 1.0) -> None:
        self._server.stop(grace).wait()
        logger.info("AegisTransportServer stopped (received=%d)", len(self._servicer.received_events))
