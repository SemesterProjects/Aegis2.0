"""Scanner 6: OS-independent Network Scanner, data models, and privacy controls."""

from __future__ import annotations

import ipaddress
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import (
    PermissionDeniedError,
    ScanResult,
    ScanStatus,
    utc_now_iso,
)

logger = get_logger("scanners.network")


def mask_mac(mac: str) -> str:
    """Mask the device-specific bytes of a MAC address while keeping the OUI prefix."""
    cleaned = mac.strip()
    if not cleaned:
        return ""
    sep = "-" if "-" in cleaned else ":"
    parts = cleaned.split(sep)
    if len(parts) != 6:
        return "[REDACTED_MAC]"
    return sep.join([parts[0], parts[1], parts[2], "**", "**", parts[5]])


def mask_public_ip(ip_str: str) -> str:
    """Mask host bits of non-private, non-loopback IP addresses for privacy."""
    cleaned = ip_str.strip()
    if not cleaned:
        return ""
    # Strip IPv6 zone ID if present (e.g. fe80::1%12)
    addr_part = cleaned.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(addr_part)
    except ValueError:
        return cleaned
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return cleaned
    if isinstance(addr, ipaddress.IPv4Address):
        octets = addr_part.split(".")
        return f"{octets[0]}.{octets[1]}.x.x"
    return f"{addr.exploded[:9]}::/32"


@dataclass
class NetworkInterface:
    name: str = ""
    is_up: bool = False
    mac_address: str = ""
    ip_addresses: list[str] = field(default_factory=list)
    speed_mbps: int | None = None
    mtu: int | None = None


@dataclass
class TCPConnection:
    local_address: str = ""
    local_port: int = 0
    remote_address: str = ""
    remote_port: int = 0
    state: str = ""
    pid: int | None = None


@dataclass
class UDPEndpoint:
    local_address: str = ""
    local_port: int = 0
    pid: int | None = None


@dataclass
class ListeningPort:
    protocol: str = ""
    local_address: str = ""
    local_port: int = 0
    pid: int | None = None


@dataclass
class DNSServerInfo:
    interface: str = ""
    addresses: list[str] = field(default_factory=list)


@dataclass
class DefaultGatewayInfo:
    interface: str = ""
    address: str = ""


@dataclass
class NetworkData:
    """Snapshot of network interfaces, sockets, listening ports, DNS, and gateways."""

    interfaces: list[NetworkInterface] = field(default_factory=list)
    tcp_connections: list[TCPConnection] = field(default_factory=list)
    udp_endpoints: list[UDPEndpoint] = field(default_factory=list)
    listening_ports: list[ListeningPort] = field(default_factory=list)
    dns_servers: list[DNSServerInfo] = field(default_factory=list)
    default_gateways: list[DefaultGatewayInfo] = field(default_factory=list)
    total_interfaces: int = 0
    total_tcp_connections: int = 0
    total_udp_endpoints: int = 0
    total_listening_ports: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("warnings", None)
        return payload


class NetworkProvider(Protocol):
    """Platform adapter contract for collecting network posture."""

    source_os: str

    def collect(self) -> NetworkData: ...


class NetworkScanner:
    """Scanner 6: Collects interfaces, TCP/UDP sockets, and listening ports."""

    name = "network_scanner"

    def __init__(
        self,
        provider: NetworkProvider,
        *,
        mask_remote_ips: bool = False,
        mask_mac_addresses: bool = False,
    ) -> None:
        self.provider = provider
        self.source_os = provider.source_os
        self.mask_remote_ips = mask_remote_ips
        self.mask_mac_addresses = mask_mac_addresses

    def scan(self) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting %s (os=%s)", self.name, self.source_os)

        try:
            data = self.provider.collect()
            if self.mask_mac_addresses:
                for iface in data.interfaces:
                    if iface.mac_address:
                        iface.mac_address = mask_mac(iface.mac_address)
            if self.mask_remote_ips:
                for conn in data.tcp_connections:
                    if conn.remote_address:
                        conn.remote_address = mask_public_ip(conn.remote_address)

            warnings = list(data.warnings)
            status = ScanStatus.PARTIAL if warnings else ScanStatus.OK
            reason_code = "PARTIAL_COLLECTION" if warnings else None
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.info(
                "Finished %s with status=%s in %.2fms (interfaces=%d, tcp=%d, udp=%d, listening=%d, warnings=%d)",
                self.name,
                status.value,
                duration_ms,
                data.total_interfaces,
                data.total_tcp_connections,
                data.total_udp_endpoints,
                data.total_listening_ports,
                len(warnings),
            )
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=status,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                data=data.to_dict(),
                warnings=warnings,
                reason_code=reason_code,
            )
        except PermissionDeniedError as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.warning("%s permission denied: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.PERMISSION_DENIED,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="PERMISSION_DENIED",
            )
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.error("%s failed: %s", self.name, exc)
            return ScanResult(
                scanner_name=self.name,
                source_os=self.source_os,
                status=ScanStatus.UNAVAILABLE,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=str(exc),
                reason_code="COLLECTION_UNAVAILABLE",
            )
