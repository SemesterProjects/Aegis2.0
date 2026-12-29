"""Windows adapter for Scanner 4: Windows Services Scanner.

Uses `psutil.win_service_iter()` to query the Windows Service Control Manager
directly without spawning PowerShell subprocesses.
"""

from __future__ import annotations

import psutil

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import PermissionDeniedError
from aegis.monitoring.scanners.services import ServiceInfo, ServicesData

logger = get_logger("windows.services")


class WindowsServiceProvider:
    """Collects Windows services metadata via psutil's Service Control Manager wrapper."""

    source_os = "windows"

    def collect(self) -> ServicesData:
        if not hasattr(psutil, "win_service_iter"):
            raise RuntimeError("psutil.win_service_iter is only available on Windows")

        warnings: list[str] = []
        services: list[ServiceInfo] = []
        access_denied_count = 0

        try:
            iterator = psutil.win_service_iter()
        except PermissionError as exc:
            raise PermissionDeniedError("Windows Service Control Manager", exc) from exc

        for svc in iterator:
            try:
                info = svc.as_dict()
                pid_val = info.get("pid")
                pid = int(pid_val) if pid_val is not None and int(pid_val) > 0 else None
                services.append(
                    ServiceInfo(
                        name=str(info.get("name") or ""),
                        display_name=str(info.get("display_name") or ""),
                        description=str(info.get("description") or ""),
                        status=str(info.get("status") or ""),
                        start_type=str(info.get("start_type") or ""),
                        executable_path=str(info.get("binpath") or ""),
                        service_account=str(info.get("username") or ""),
                        pid=pid,
                    )
                )
            except psutil.NoSuchProcess:
                continue
            except (psutil.AccessDenied, PermissionError):
                access_denied_count += 1
                try:
                    services.append(
                        ServiceInfo(
                            name=svc.name(),
                            display_name=svc.display_name(),
                            status="access_denied",
                        )
                    )
                except Exception:
                    pass
            except Exception as exc:
                logger.debug("Skipping service entry due to error: %s", exc)
                continue

        if access_denied_count > 0:
            warnings.append(
                f"Detailed configuration denied for {access_denied_count} protected service(s)"
            )

        running_count = sum(1 for s in services if s.status.lower() == "running")
        stopped_count = sum(1 for s in services if s.status.lower() == "stopped")

        return ServicesData(
            services=services,
            total_services=len(services),
            running_services=running_count,
            stopped_services=stopped_count,
            warnings=warnings,
        )
