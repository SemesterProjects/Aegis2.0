"""Central Scanner Manager for orchestrating endpoint scanners."""

from __future__ import annotations

import concurrent.futures
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import BaseScanner, ScanResult, ScanStatus, utc_now_iso

logger = get_logger("scanners.manager")


@dataclass
class ScanRunReport:
    """Combined structured report produced by a ScannerManager execution."""

    run_id: str
    source_os: str
    started_at: str
    completed_at: str
    duration_ms: float
    overall_status: str
    results: list[ScanResult] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source_os": self.source_os,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_ms": self.duration_ms,
            "overall_status": self.overall_status,
            "summary": dict(self.summary),
            "results": [r.to_dict() for r in self.results],
        }


def _compute_summary(results: list[ScanResult]) -> tuple[dict[str, int], str]:
    counts = {
        "total": len(results),
        "ok": 0,
        "partial": 0,
        "permission_denied": 0,
        "unavailable": 0,
    }
    for res in results:
        if res.status == ScanStatus.OK:
            counts["ok"] += 1
        elif res.status == ScanStatus.PARTIAL:
            counts["partial"] += 1
        elif res.status == ScanStatus.PERMISSION_DENIED:
            counts["permission_denied"] += 1
        else:
            counts["unavailable"] += 1

    if counts["total"] == 0:
        overall = ScanStatus.UNAVAILABLE.value
    elif counts["ok"] == counts["total"]:
        overall = ScanStatus.OK.value
    elif counts["ok"] == 0 and counts["partial"] == 0:
        overall = ScanStatus.UNAVAILABLE.value
    else:
        overall = ScanStatus.PARTIAL.value
    return counts, overall


class ScannerManager:
    """Executes all or selected scanners while isolating individual failures and timeouts."""

    def __init__(
        self,
        scanners: Iterable[BaseScanner],
        source_os: str = "windows",
        *,
        scanner_timeout_seconds: float | None = None,
    ) -> None:
        self._scanners: dict[str, BaseScanner] = {}
        for scanner in scanners:
            self._scanners[scanner.name] = scanner
        self.source_os = source_os
        self.scanner_timeout_seconds = scanner_timeout_seconds

    def list_scanners(self) -> list[str]:
        return list(self._scanners.keys())

    def _execute_safe(self, scanner: BaseScanner) -> ScanResult:
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        try:
            if self.scanner_timeout_seconds is not None and self.scanner_timeout_seconds > 0:
                pool = concurrent.futures.ThreadPoolExecutor(
                    max_workers=1,
                    thread_name_prefix=f"scan-{scanner.name}",
                )
                future = pool.submit(scanner.scan)
                try:
                    result = future.result(timeout=self.scanner_timeout_seconds)
                    pool.shutdown(wait=False)
                    return result
                except concurrent.futures.TimeoutError:
                    pool.shutdown(wait=False)
                    duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
                    logger.warning(
                        "Scanner %s timed out after %.2fs",
                        scanner.name,
                        self.scanner_timeout_seconds,
                    )
                    return ScanResult(
                        scanner_name=scanner.name,
                        source_os=getattr(scanner, "source_os", self.source_os),
                        status=ScanStatus.UNAVAILABLE,
                        started_at=started_at,
                        completed_at=utc_now_iso(),
                        duration_ms=duration_ms,
                        error=f"Scanner timed out after {self.scanner_timeout_seconds}s",
                        reason_code="SCANNER_TIMEOUT",
                    )
            return scanner.scan()
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
            logger.error("Unhandled error in %s: %s", scanner.name, exc)
            return ScanResult(
                scanner_name=scanner.name,
                source_os=getattr(scanner, "source_os", self.source_os),
                status=ScanStatus.UNAVAILABLE,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=duration_ms,
                error=f"Unhandled scanner error: {exc}",
                reason_code="COLLECTION_UNAVAILABLE",
            )

    def run_one(self, scanner_name: str) -> ScanResult:
        if scanner_name not in self._scanners:
            available = ", ".join(self._scanners.keys())
            raise ValueError(f"Unknown scanner {scanner_name!r}. Available: {available}")
        return self._execute_safe(self._scanners[scanner_name])

    def run_selected(self, scanner_names: list[str] | None = None) -> ScanRunReport:
        if scanner_names is None:
            targets = list(self._scanners.values())
        else:
            targets = []
            for name in scanner_names:
                if name not in self._scanners:
                    available = ", ".join(self._scanners.keys())
                    raise ValueError(f"Unknown scanner {name!r}. Available: {available}")
                targets.append(self._scanners[name])

        run_id = str(uuid.uuid4())
        started_at = utc_now_iso()
        start_perf = time.perf_counter()
        logger.info("Starting scan run %s (%d scanner(s))", run_id, len(targets))

        results: list[ScanResult] = []
        for scanner in targets:
            results.append(self._execute_safe(scanner))

        duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 2)
        summary, overall = _compute_summary(results)
        logger.info(
            "Completed scan run %s with status=%s in %.2fms (summary=%s)",
            run_id,
            overall,
            duration_ms,
            summary,
        )
        return ScanRunReport(
            run_id=run_id,
            source_os=self.source_os,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            overall_status=overall,
            results=results,
            summary=summary,
        )

    def run_all(self) -> ScanRunReport:
        return self.run_selected(None)
