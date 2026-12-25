"""Short CLI runner for the AEGIS Endpoint Monitoring Module.

Examples:
    python -m aegis.monitoring --list
    python -m aegis.monitoring --scanner system_info
    python -m aegis.monitoring --scanner network --quiet
    python -m aegis.monitoring --scanner all --fast --db aegis_monitoring.db
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import uuid

from aegis.monitoring.logging_config import configure_logging
from aegis.monitoring.platforms.windows import create_windows_manager
from aegis.monitoring.scanners.manager import ScanRunReport, _compute_summary
from aegis.monitoring.storage import open_monitoring_store
from aegis.monitoring.uem import UEMNormalizer

_ALIASES = {
    "system_info": "system_info_scanner",
    "user_accounts": "user_account_scanner",
    "users": "user_account_scanner",
    "processes": "process_scanner",
    "process": "process_scanner",
    "services": "services_scanner",
    "startup": "startup_scanner",
    "network": "network_scanner",
    "firewall": "firewall_scanner",
    "security": "security_config_scanner",
    "security_config": "security_config_scanner",
    "filesystem": "file_system_scanner",
    "file_system": "file_system_scanner",
    "files": "file_system_scanner",
    "scheduled_tasks": "scheduled_tasks_scanner",
    "tasks": "scheduled_tasks_scanner",
    "event_logs": "event_log_scanner",
    "events": "event_log_scanner",
    "installed_software": "installed_software_scanner",
    "software": "installed_software_scanner",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m aegis.monitoring",
        description="Run AEGIS Phase 1 Windows endpoint scanners.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available scanners and exit.",
    )
    parser.add_argument(
        "--scanner",
        default="all",
        help="Scanner name or alias to run (or 'all' for all 6 scanners).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Skip Authenticode signature lookups for faster process/startup scans.",
    )
    parser.add_argument(
        "--signature-timeout",
        type=float,
        default=30.0,
        help="Timeout in seconds for batched process signature lookup (default: 30.0).",
    )
    parser.add_argument(
        "--db",
        default="",
        help="Optional SQLite database path to normalize and persist results.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress INFO logs and print only JSON output.",
    )
    args = parser.parse_args(argv)

    configure_logging(level=logging.WARNING if args.quiet else logging.INFO)
    manager = create_windows_manager(
        include_signatures=not args.fast,
        signature_timeout=args.signature_timeout,
    )

    if args.list:
        print("Available scanners:")
        for name in manager.list_scanners():
            print(f"  - {name}")
        return 0

    target = args.scanner.strip().lower()
    if target == "all":
        report = manager.run_all()
        if args.db:
            bundle = UEMNormalizer().normalize_report(report)
            with open_monitoring_store(args.db) as store:
                store.save_bundle(bundle, report=report)
                ok, msg = store.verify_integrity()
                output = {
                    "report": report.to_dict(),
                    "storage": store.stats(),
                    "integrity": {"valid": ok, "message": msg},
                }
            print(json.dumps(output, indent=2))
            return 0
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    resolved = _ALIASES.get(target, target)
    try:
        result = manager.run_one(resolved)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.db:
        summary, overall = _compute_summary([result])
        single_report = ScanRunReport(
            run_id=str(uuid.uuid4()),
            source_os=result.source_os,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_ms=result.duration_ms,
            overall_status=overall,
            results=[result],
            summary=summary,
        )
        bundle = UEMNormalizer().normalize_report(single_report)
        with open_monitoring_store(args.db) as store:
            store.save_bundle(bundle, report=single_report)
    print(json.dumps(result.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
