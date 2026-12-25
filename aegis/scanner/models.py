"""Data models for baseline endpoint scanner results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


def _strip_none_optional(data: dict[str, Any], optional_keys: tuple[str, ...]) -> dict[str, Any]:
    for key in optional_keys:
        if data.get(key) is None:
            data.pop(key, None)
    return data


@dataclass
class Disk:
    device_id: str = ""
    volume_name: str = ""
    size_bytes: int = 0
    free_bytes: int = 0
    filesystem: str = ""


@dataclass
class SystemInfo:
    hostname: str = ""
    os_version: str = ""
    os_build: str = ""
    architecture: str = ""
    ram_bytes: int = 0
    secure_boot_enabled: bool | None = None
    disks: list[Disk] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SystemInfo:
        disks = [
            Disk(**d) if isinstance(d, dict) else d for d in (data.get("disks") or [])
        ]
        return cls(
            hostname=data.get("hostname", "") or "",
            os_version=data.get("os_version", "") or "",
            os_build=data.get("os_build", "") or "",
            architecture=data.get("architecture", "") or "",
            ram_bytes=int(data.get("ram_bytes") or 0),
            secure_boot_enabled=data.get("secure_boot_enabled"),
            disks=disks,
        )


@dataclass
class LockoutPolicy:
    threshold: str = ""
    duration: str = ""
    window: str = ""


@dataclass
class LocalAccount:
    name: str = ""
    sid: str = ""
    enabled: bool = False
    domain: str = ""
    group_names: list[str] = field(default_factory=list)
    lockout_policy: LockoutPolicy | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none_optional(asdict(self), ("lockout_policy",))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LocalAccount:
        lp_data = data.get("lockout_policy")
        lp = LockoutPolicy(**lp_data) if isinstance(lp_data, dict) else lp_data
        return cls(
            name=data.get("name", "") or "",
            sid=data.get("sid", "") or "",
            enabled=bool(data.get("enabled", False)),
            domain=data.get("domain", "") or "",
            group_names=list(data.get("group_names") or []),
            lockout_policy=lp,
        )


@dataclass
class Signature:
    status: str = ""
    signer: str = ""


@dataclass
class ProcessRecord:
    pid: int = 0
    ppid: int = 0
    name: str = ""
    path: str = ""
    command_line: str = ""
    user: str = ""
    sha256: str = ""
    signature: Signature = field(default_factory=Signature)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProcessRecord:
        sig_data = data.get("signature")
        sig = Signature(**sig_data) if isinstance(sig_data, dict) else (sig_data or Signature())
        return cls(
            pid=int(data.get("pid") or 0),
            ppid=int(data.get("ppid") or 0),
            name=data.get("name", "") or "",
            path=data.get("path", "") or "",
            command_line=data.get("command_line", "") or "",
            user=data.get("user", "") or "",
            sha256=data.get("sha256", "") or "",
            signature=sig,
        )


@dataclass
class Service:
    name: str = ""
    display_name: str = ""
    state: str = ""
    start_mode: str = ""
    binary_path: str = ""
    service_user: str = ""
    is_signed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none_optional(asdict(self), ("is_signed",))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Service:
        return cls(
            name=data.get("name", "") or "",
            display_name=data.get("display_name", "") or "",
            state=data.get("state", "") or "",
            start_mode=data.get("start_mode", "") or "",
            binary_path=data.get("binary_path", "") or "",
            service_user=data.get("service_user", "") or "",
            is_signed=data.get("is_signed"),
        )


@dataclass
class StartupEntry:
    name: str = ""
    command: str = ""
    location: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScheduledTask:
    name: str = ""
    path: str = ""
    state: str = ""
    author: str = ""
    action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TCPConnection:
    local_address: str = ""
    local_port: int = 0
    remote_address: str = ""
    remote_port: int = 0
    state: str = ""
    pid: int = 0


@dataclass
class UDPListener:
    local_address: str = ""
    local_port: int = 0
    pid: int = 0


@dataclass
class InterfaceInfo:
    name: str = ""
    addresses: list[str] = field(default_factory=list)
    mac_address: str = ""
    status: str = ""


@dataclass
class DNSServer:
    interface: str = ""
    addresses: list[str] = field(default_factory=list)


@dataclass
class Gateway:
    interface: str = ""
    address: str = ""


@dataclass
class NetworkInfo:
    tcp_connections: list[TCPConnection] = field(default_factory=list)
    udp_listeners: list[UDPListener] = field(default_factory=list)
    interfaces: list[InterfaceInfo] = field(default_factory=list)
    dns_servers: list[DNSServer] = field(default_factory=list)
    gateways: list[Gateway] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NetworkInfo:
        return cls(
            tcp_connections=[
                TCPConnection(**x) if isinstance(x, dict) else x
                for x in (data.get("tcp_connections") or [])
            ],
            udp_listeners=[
                UDPListener(**x) if isinstance(x, dict) else x
                for x in (data.get("udp_listeners") or [])
            ],
            interfaces=[
                InterfaceInfo(**x) if isinstance(x, dict) else x
                for x in (data.get("interfaces") or [])
            ],
            dns_servers=[
                DNSServer(**x) if isinstance(x, dict) else x
                for x in (data.get("dns_servers") or [])
            ],
            gateways=[
                Gateway(**x) if isinstance(x, dict) else x
                for x in (data.get("gateways") or [])
            ],
        )


@dataclass
class DefenderStatus:
    status: str = ""
    realtime_protection: bool | None = None
    reason_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not data.get("reason_code"):
            data.pop("reason_code", None)
        return data


@dataclass
class FirewallProfile:
    name: str = ""
    enabled: bool | None = None
    status: str = ""


@dataclass
class UACStatus:
    level: str = ""
    status: str = ""


@dataclass
class SecurityInfo:
    defender: DefenderStatus = field(default_factory=DefenderStatus)
    firewall_profiles: list[FirewallProfile] = field(default_factory=list)
    uac: UACStatus = field(default_factory=UACStatus)

    def to_dict(self) -> dict[str, Any]:
        return {
            "defender": self.defender.to_dict(),
            "firewall_profiles": [asdict(p) for p in self.firewall_profiles],
            "uac": asdict(self.uac),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityInfo:
        def_data = data.get("defender")
        defender = (
            DefenderStatus(**def_data) if isinstance(def_data, dict) else DefenderStatus()
        )
        firewalls = [
            FirewallProfile(**p) if isinstance(p, dict) else p
            for p in (data.get("firewall_profiles") or [])
        ]
        uac_data = data.get("uac")
        uac = UACStatus(**uac_data) if isinstance(uac_data, dict) else UACStatus()
        return cls(defender=defender, firewall_profiles=firewalls, uac=uac)
