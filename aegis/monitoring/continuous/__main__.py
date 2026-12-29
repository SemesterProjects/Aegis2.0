"""CLI entry point for the 24/7 Continuous Endpoint Monitoring Service.

Examples:
    python -m aegis.monitoring.continuous --db aegis_monitoring.db --fast --max-cycles 2
    python -m aegis.monitoring.continuous --db aegis_monitoring.db --fast-interval 30 --slow-interval 300 --log-file logs/aegis.log
    python -m aegis.monitoring.continuous --status --health-file C:\\ProgramData\\AEGIS\\health.json
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from aegis.monitoring.continuous.instance_lock import (
    InstanceAlreadyRunningError,
    InstanceLock,
)
from aegis.monitoring.continuous.service import (
    ContinuousMonitorConfig,
    ContinuousMonitorService,
)
from aegis.monitoring.logging_config import configure_logging
from aegis.monitoring.platforms.windows import create_windows_manager
from aegis.monitoring.storage import open_monitoring_store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m aegis.monitoring.continuous",
        description="Run AEGIS continuous Windows endpoint monitoring service.",
    )
    parser.add_argument(
        "--db",
        default="aegis_monitoring.db",
        help="SQLite database path (default: aegis_monitoring.db).",
    )
    parser.add_argument(
        "--fast-interval",
        type=float,
        default=15.0,
        help="Seconds between fast-tier cycles (default: 15.0).",
    )
    parser.add_argument(
        "--slow-interval",
        type=float,
        default=120.0,
        help="Seconds between slow-tier posture cycles (default: 120.0).",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        help="Optional number of cycles before exiting (useful for demos/testing).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Skip Authenticode signature lookups for faster cycles.",
    )
    parser.add_argument(
        "--health-file",
        default=None,
        help="Optional path to write/read JSON health status.",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Optional path for rotating file logs (5 MB x 5 backups).",
    )
    parser.add_argument(
        "--lock-file",
        default=None,
        help="Optional lock file path to prevent duplicate monitor instances.",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Read and print health JSON from --health-file and exit.",
    )
    args = parser.parse_args(argv)

    if args.status:
        health_path = Path(args.health_file or r"C:\ProgramData\AEGIS\health.json")
        if not health_path.is_file():
            print(json.dumps({"state": "UNKNOWN", "error": f"Health file not found: {health_path}"}))
            return 1
        print(health_path.read_text(encoding="utf-8"))
        return 0

    configure_logging(level=logging.INFO, log_file=args.log_file, console=True)
    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    lock_path = Path(args.lock_file) if args.lock_file else Path(f"{args.db}.lock")
    lock = InstanceLock(lock_path)
    try:
        lock.acquire()
    except InstanceAlreadyRunningError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        manager = create_windows_manager(include_signatures=not args.fast)
        config = ContinuousMonitorConfig(
            fast_interval_seconds=args.fast_interval,
            slow_interval_seconds=args.slow_interval,
            max_cycles=args.max_cycles,
            health_file=args.health_file,
        )

        with open_monitoring_store(args.db) as store:
            service = ContinuousMonitorService(manager, store, config)
            service.run_forever(stop_event=stop_event)
            ok, msg = store.verify_integrity()
            summary = {
                "health": service.health.to_dict(),
                "storage": store.stats(),
                "integrity": {"valid": ok, "message": msg},
            }
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
