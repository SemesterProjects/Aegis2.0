"""Windows platform adapter and ScannerManager factory for AEGIS monitoring."""

from __future__ import annotations

from aegis.monitoring.platforms.windows.event_logs_win import WindowsEventLogProvider
from aegis.monitoring.platforms.windows.file_system_win import WindowsFileSystemProvider
from aegis.monitoring.platforms.windows.firewall_win import WindowsFirewallProvider
from aegis.monitoring.platforms.windows.installed_software_win import (
    WindowsInstalledSoftwareProvider,
)
from aegis.monitoring.platforms.windows.network_win import WindowsNetworkProvider
from aegis.monitoring.platforms.windows.processes_win import WindowsProcessProvider
from aegis.monitoring.platforms.windows.scheduled_tasks_win import (
    WindowsScheduledTasksProvider,
)
from aegis.monitoring.platforms.windows.security_config_win import (
    WindowsSecurityConfigProvider,
)
from aegis.monitoring.platforms.windows.services_win import WindowsServiceProvider
from aegis.monitoring.platforms.windows.startup_win import WindowsStartupProvider
from aegis.monitoring.platforms.windows.system_info_win import WindowsSystemInfoProvider
from aegis.monitoring.platforms.windows.user_accounts_win import WindowsUserAccountProvider
from aegis.monitoring.scanners.base import BaseScanner
from aegis.monitoring.scanners.event_logs import EventLogScanner
from aegis.monitoring.scanners.file_system import FileSystemScanner
from aegis.monitoring.scanners.firewall import FirewallScanner
from aegis.monitoring.scanners.installed_software import InstalledSoftwareScanner
from aegis.monitoring.scanners.manager import ScannerManager
from aegis.monitoring.scanners.network import NetworkScanner
from aegis.monitoring.scanners.processes import ProcessScanner
from aegis.monitoring.scanners.scheduled_tasks import ScheduledTasksScanner
from aegis.monitoring.scanners.security_config import SecurityConfigScanner
from aegis.monitoring.scanners.services import ServicesScanner
from aegis.monitoring.scanners.startup import StartupScanner
from aegis.monitoring.scanners.system_info import SystemInfoScanner
from aegis.monitoring.scanners.user_accounts import UserAccountScanner


def create_windows_scanners(
    *,
    include_signatures: bool = True,
    signature_timeout: float = 30.0,
    mask_remote_ips: bool = False,
    mask_mac_addresses: bool = False,
    allowed_file_dirs: list[str] | None = None,
    event_lookback_hours: int = 24,
) -> list[BaseScanner]:
    """Build all twelve Windows baseline scanners in standard pipeline order."""
    return [
        SystemInfoScanner(WindowsSystemInfoProvider()),
        UserAccountScanner(WindowsUserAccountProvider()),
        ProcessScanner(
            WindowsProcessProvider(
                include_signatures=include_signatures,
                signature_timeout=signature_timeout,
            )
        ),
        ServicesScanner(WindowsServiceProvider()),
        StartupScanner(WindowsStartupProvider(include_signatures=include_signatures)),
        NetworkScanner(
            WindowsNetworkProvider(),
            mask_remote_ips=mask_remote_ips,
            mask_mac_addresses=mask_mac_addresses,
        ),
        FirewallScanner(WindowsFirewallProvider()),
        SecurityConfigScanner(WindowsSecurityConfigProvider()),
        FileSystemScanner(
            WindowsFileSystemProvider(
                allowed_dirs=allowed_file_dirs,
                include_signatures=include_signatures,
            )
        ),
        ScheduledTasksScanner(WindowsScheduledTasksProvider()),
        EventLogScanner(WindowsEventLogProvider(lookback_hours=event_lookback_hours)),
        InstalledSoftwareScanner(
            WindowsInstalledSoftwareProvider(include_signatures=include_signatures)
        ),
    ]


def create_windows_manager(
    *,
    include_signatures: bool = True,
    signature_timeout: float = 30.0,
    mask_remote_ips: bool = False,
    mask_mac_addresses: bool = False,
    allowed_file_dirs: list[str] | None = None,
    event_lookback_hours: int = 24,
) -> ScannerManager:
    """Create a ScannerManager preloaded with all twelve Windows scanners."""
    scanners = create_windows_scanners(
        include_signatures=include_signatures,
        signature_timeout=signature_timeout,
        mask_remote_ips=mask_remote_ips,
        mask_mac_addresses=mask_mac_addresses,
        allowed_file_dirs=allowed_file_dirs,
        event_lookback_hours=event_lookback_hours,
    )
    return ScannerManager(scanners, source_os="windows")


__all__ = [
    "WindowsEventLogProvider",
    "WindowsFileSystemProvider",
    "WindowsFirewallProvider",
    "WindowsInstalledSoftwareProvider",
    "WindowsNetworkProvider",
    "WindowsProcessProvider",
    "WindowsScheduledTasksProvider",
    "WindowsSecurityConfigProvider",
    "WindowsServiceProvider",
    "WindowsStartupProvider",
    "WindowsSystemInfoProvider",
    "WindowsUserAccountProvider",
    "create_windows_manager",
    "create_windows_scanners",
]
