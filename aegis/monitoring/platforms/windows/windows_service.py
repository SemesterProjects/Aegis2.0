"""Windows Service Control Manager (SCM) wrapper for AEGIS Continuous Monitoring.

Default service data directory: `C:\\ProgramData\\AEGIS\\`
- Database: `C:\\ProgramData\\AEGIS\\aegis_monitoring.db`
- Lock file: `C:\\ProgramData\\AEGIS\\aegis_monitoring.lock`
- Health JSON: `C:\\ProgramData\\AEGIS\\health.json`
- Rotating log: `C:\\ProgramData\\AEGIS\\logs\\aegis_monitor.log`
- Optional config override: `C:\\ProgramData\\AEGIS\\service_config.json`

Requires optional `pywin32` package when registering/running under SCM:
    pip install -e ".[windows-service]"
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Ensure the repository root is importable when hosted by pythonservice.exe (SCM)
_REPO_ROOT = str(Path(__file__).resolve().parents[4])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from aegis.monitoring.continuous.instance_lock import (
    InstanceAlreadyRunningError,
    InstanceLock,
)
from aegis.monitoring.continuous.service import (
    ContinuousMonitorConfig,
    ContinuousMonitorService,
)
from aegis.monitoring.logging_config import configure_logging, get_logger
from aegis.monitoring.platforms.windows import create_windows_manager
from aegis.monitoring.storage import open_monitoring_store

logger = get_logger("windows.service")

SERVICE_NAME = "AegisMonitorService"
SERVICE_DISPLAY_NAME = "AEGIS Endpoint Monitoring Service"
SERVICE_DESCRIPTION = (
    "Read-only background endpoint monitoring service for AEGIS "
    "(12 baseline subsystems, change detection, UEM normalization, SQLite evidence chain)."
)
DEFAULT_DATA_DIR = Path(os.environ.get("AEGIS_DATA_DIR", r"C:\ProgramData\AEGIS"))


@dataclass
class WindowsServiceSettings:
    """Resolved paths and polling settings for the Windows background service."""

    data_dir: Path = DEFAULT_DATA_DIR
    db_path: Path = DEFAULT_DATA_DIR / "aegis_monitoring.db"
    lock_path: Path = DEFAULT_DATA_DIR / "aegis_monitoring.lock"
    health_file: Path = DEFAULT_DATA_DIR / "health.json"
    log_file: Path = DEFAULT_DATA_DIR / "logs" / "aegis_monitor.log"
    fast_mode: bool = True
    fast_interval_seconds: float = 30.0
    slow_interval_seconds: float = 300.0
    retention_max_runs: int = 50
    max_log_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 5

    @classmethod
    def load(cls, data_dir: Path | None = None) -> WindowsServiceSettings:
        base = data_dir or DEFAULT_DATA_DIR
        cfg_file = base / "service_config.json"
        raw: dict[str, Any] = {}
        if cfg_file.is_file():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    raw = loaded
            except Exception as exc:
                logger.warning("Failed to parse %s; using defaults: %s", cfg_file, exc)

        return cls(
            data_dir=base,
            db_path=Path(raw.get("db_path", base / "aegis_monitoring.db")),
            lock_path=Path(raw.get("lock_path", base / "aegis_monitoring.lock")),
            health_file=Path(raw.get("health_file", base / "health.json")),
            log_file=Path(raw.get("log_file", base / "logs" / "aegis_monitor.log")),
            fast_mode=bool(raw.get("fast_mode", True)),
            fast_interval_seconds=float(raw.get("fast_interval_seconds", 30.0)),
            slow_interval_seconds=float(raw.get("slow_interval_seconds", 300.0)),
            retention_max_runs=int(raw.get("retention_max_runs", 50)),
            max_log_bytes=int(raw.get("max_log_bytes", 5 * 1024 * 1024)),
            log_backup_count=int(raw.get("log_backup_count", 5)),
        )


def run_service_body(
    settings: WindowsServiceSettings,
    stop_event: threading.Event,
    *,
    manager_factory=None,
    store_factory=None,
    max_cycles: int | None = None,
) -> int:
    """Testable core execution body called by SCM `SvcDoRun()`.

    Returns exit code: 0 on graceful stop, 2 if duplicate instance, 1 on crash.
    """
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    configure_logging(
        level=logging.INFO,
        log_file=settings.log_file,
        max_bytes=settings.max_log_bytes,
        backup_count=settings.log_backup_count,
        console=False,
    )

    lock = InstanceLock(settings.lock_path)
    try:
        lock.acquire()
    except InstanceAlreadyRunningError as exc:
        logger.error("Duplicate service instance blocked: %s", exc)
        return 2

    try:
        logger.info(
            "Starting %s (db=%s, fast=%s, fast_interval=%.1fs, slow_interval=%.1fs)",
            SERVICE_NAME,
            settings.db_path,
            settings.fast_mode,
            settings.fast_interval_seconds,
            settings.slow_interval_seconds,
        )
        make_manager = manager_factory or (
            lambda: create_windows_manager(include_signatures=not settings.fast_mode)
        )
        make_store = store_factory or (lambda: open_monitoring_store(settings.db_path))

        config = ContinuousMonitorConfig(
            fast_interval_seconds=settings.fast_interval_seconds,
            slow_interval_seconds=settings.slow_interval_seconds,
            max_cycles=max_cycles,
            retention_max_runs=settings.retention_max_runs,
            health_file=str(settings.health_file),
        )
        manager = make_manager()
        with make_store() as store:
            service = ContinuousMonitorService(manager, store, config)
            service.run_forever(stop_event=stop_event)
        logger.info("%s stopped cleanly", SERVICE_NAME)
        return 0
    except Exception as exc:
        logger.exception("%s crashed unexpectedly: %s", SERVICE_NAME, exc)
        return 1
    finally:
        lock.release()


def _load_pywin32():
    try:
        import servicemanager  # type: ignore[import-not-found]
        import win32event  # type: ignore[import-not-found]
        import win32service  # type: ignore[import-not-found]
        import win32serviceutil  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ImportError(
            "pywin32 is required to run as a Windows Service. "
            "Install with: python -m pip install pywin32"
        ) from exc
    return win32serviceutil, win32service, win32event, servicemanager


def _build_service_class():
    win32serviceutil, win32service, win32event, servicemanager = _load_pywin32()

    class AegisMonitorService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self._hwait_stop = win32event.CreateEvent(None, 0, 0, None)
            self._stop_event = threading.Event()

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._stop_event.set()
            win32event.SetEvent(self._hwait_stop)

        def SvcDoRun(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            exit_code = run_service_body(WindowsServiceSettings.load(), self._stop_event)
            if exit_code != 0:
                servicemanager.LogErrorMsg(
                    f"{self._svc_name_} exited with non-zero code {exit_code}"
                )
            else:
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STOPPED,
                    (self._svc_name_, ""),
                )

    return AegisMonitorService


# Expose AegisMonitorService at module level so pythonservice.exe (SCM) can import it.
try:
    AegisMonitorService = _build_service_class()
except ImportError:
    AegisMonitorService = None  # type: ignore[assignment,misc]


def main() -> int:
    win32serviceutil, _, _, servicemanager = _load_pywin32()
    cls = AegisMonitorService or _build_service_class()

    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(cls)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(cls)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
