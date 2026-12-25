"""Windows adapter for Scanner 6: Network Scanner.

Uses `psutil` (`net_if_addrs`, `net_if_stats`, `net_connections`) to collect
network interfaces, IP/MAC addresses, active TCP/UDP sockets, and listening
ports without collecting packet payloads or browsing history.
"""

from __future__ import annotations

import socket

import psutil

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.network import (
    ListeningPort,
    NetworkData,
    NetworkInterface,
    TCPConnection,
    UDPEndpoint,
)

logger = get_logger("windows.network")


class WindowsNetworkProvider:
    """Collects Windows network interfaces, sockets, and listening ports."""

    source_os = "windows"

    def collect(self) -> NetworkData:
        warnings: list[str] = []
        interfaces: list[NetworkInterface] = []

        addrs_map = psutil.net_if_addrs()
        stats_map = psutil.net_if_stats()
        link_family = getattr(psutil, "AF_LINK", -1)

        for name, addr_list in addrs_map.items():
            mac = ""
            ips: list[str] = []
            for addr in addr_list:
                if addr.family == link_family:
                    mac = str(addr.address or "")
                elif addr.family in (socket.AF_INET, socket.AF_INET6):
                    if addr.address:
                        ips.append(str(addr.address))
            stat = stats_map.get(name)
            interfaces.append(
                NetworkInterface(
                    name=name,
                    is_up=bool(stat.isup) if stat else False,
                    mac_address=mac,
                    ip_addresses=ips,
                    speed_mbps=int(stat.speed) if stat and stat.speed else None,
                    mtu=int(stat.mtu) if stat and stat.mtu else None,
                )
            )

        tcp_connections: list[TCPConnection] = []
        udp_endpoints: list[UDPEndpoint] = []
        listening_ports: list[ListeningPort] = []

        try:
            conns = psutil.net_connections(kind="inet")
            for conn in conns:
                laddr_ip = str(conn.laddr.ip) if conn.laddr else ""
                laddr_port = int(conn.laddr.port) if conn.laddr else 0
                raddr_ip = str(conn.raddr.ip) if conn.raddr else ""
                raddr_port = int(conn.raddr.port) if conn.raddr else 0
                pid = int(conn.pid) if conn.pid else None

                if conn.type == socket.SOCK_STREAM:
                    state = str(conn.status or "")
                    tcp_connections.append(
                        TCPConnection(
                            local_address=laddr_ip,
                            local_port=laddr_port,
                            remote_address=raddr_ip,
                            remote_port=raddr_port,
                            state=state,
                            pid=pid,
                        )
                    )
                    if state == psutil.CONN_LISTEN:
                        listening_ports.append(
                            ListeningPort(
                                protocol="TCP",
                                local_address=laddr_ip,
                                local_port=laddr_port,
                                pid=pid,
                            )
                        )
                elif conn.type == socket.SOCK_DGRAM:
                    udp_endpoints.append(
                        UDPEndpoint(
                            local_address=laddr_ip,
                            local_port=laddr_port,
                            pid=pid,
                        )
                    )
                    listening_ports.append(
                        ListeningPort(
                            protocol="UDP",
                            local_address=laddr_ip,
                            local_port=laddr_port,
                            pid=pid,
                        )
                    )
        except (psutil.AccessDenied, PermissionError) as exc:
            logger.warning("Socket enumeration access denied: %s", exc)
            warnings.append(f"Socket enumeration requires elevated privileges: {exc}")
        except Exception as exc:
            logger.warning("Socket enumeration unavailable: %s", exc)
            warnings.append(f"Socket enumeration unavailable: {exc}")

        return NetworkData(
            interfaces=interfaces,
            tcp_connections=tcp_connections,
            udp_endpoints=udp_endpoints,
            listening_ports=listening_ports,
            total_interfaces=len(interfaces),
            total_tcp_connections=len(tcp_connections),
            total_udp_endpoints=len(udp_endpoints),
            total_listening_ports=len(listening_ports),
            warnings=warnings,
        )
