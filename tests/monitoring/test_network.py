"""Unit tests for Scanner 6: Network Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.network import (
    DNSServerInfo,
    DefaultGatewayInfo,
    ListeningPort,
    NetworkData,
    NetworkInterface,
    NetworkScanner,
    TCPConnection,
    UDPEndpoint,
    mask_mac,
    mask_public_ip,
)


@dataclass
class FakeNetworkProvider:
    data: NetworkData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> NetworkData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> NetworkData:
    interfaces = [
        NetworkInterface(
            name="Ethernet",
            is_up=True,
            mac_address="AA-BB-CC-11-22-33",
            ip_addresses=["192.168.1.45"],
            speed_mbps=1000,
            mtu=1500,
        )
    ]
    tcp = [
        TCPConnection(
            local_address="192.168.1.45",
            local_port=52001,
            remote_address="93.184.216.34",
            remote_port=443,
            state="ESTABLISHED",
            pid=4012,
        ),
        TCPConnection(
            local_address="192.168.1.45",
            local_port=52002,
            remote_address="10.0.0.5",
            remote_port=22,
            state="ESTABLISHED",
            pid=4012,
        ),
    ]
    udp = [UDPEndpoint(local_address="0.0.0.0", local_port=5353, pid=1200)]
    listening = [ListeningPort(protocol="UDP", local_address="0.0.0.0", local_port=5353, pid=1200)]
    return NetworkData(
        interfaces=interfaces,
        tcp_connections=tcp,
        udp_endpoints=udp,
        listening_ports=listening,
        dns_servers=[DNSServerInfo(interface="Ethernet", addresses=["8.8.8.8"])],
        default_gateways=[DefaultGatewayInfo(interface="Ethernet", address="192.168.1.1")],
        total_interfaces=1,
        total_tcp_connections=2,
        total_udp_endpoints=1,
        total_listening_ports=1,
        warnings=warnings or [],
    )


def test_privacy_masking_helpers() -> None:
    assert mask_mac("AA-BB-CC-11-22-33") == "AA-BB-CC-**-**-33"
    assert mask_mac("aa:bb:cc:11:22:33") == "aa:bb:cc:**:**:33"
    assert mask_public_ip("93.184.216.34") == "93.184.x.x"
    assert mask_public_ip("192.168.1.45") == "192.168.1.45"
    assert mask_public_ip("127.0.0.1") == "127.0.0.1"


def test_network_scanner_ok_with_privacy_controls() -> None:
    scanner = NetworkScanner(
        FakeNetworkProvider(data=_sample_data()),
        mask_remote_ips=True,
        mask_mac_addresses=True,
    )
    result = scanner.scan()

    assert result.scanner_name == "network_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.data["interfaces"][0]["mac_address"] == "AA-BB-CC-**-**-33"
    assert result.data["tcp_connections"][0]["remote_address"] == "93.184.x.x"
    # Private IPs stay intact for local topology correlation
    assert result.data["tcp_connections"][1]["remote_address"] == "10.0.0.5"
    assert result.data["dns_servers"][0]["addresses"] == ["8.8.8.8"]
    assert result.data["default_gateways"][0]["address"] == "192.168.1.1"

    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["status"] == "OK"


def test_network_scanner_partial_with_warnings() -> None:
    provider = FakeNetworkProvider(
        data=_sample_data(warnings=["Socket enumeration requires elevated privileges"])
    )
    result = NetworkScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"


def test_network_scanner_permission_denied() -> None:
    provider = FakeNetworkProvider(
        error=PermissionDeniedError("Network socket query", "Access is denied")
    )
    result = NetworkScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"


def test_network_scanner_unavailable_on_error() -> None:
    provider = FakeNetworkProvider(error=RuntimeError("Network subsystem error"))
    result = NetworkScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"
