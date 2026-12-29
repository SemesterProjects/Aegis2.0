"""Safe read-only PowerShell / CIM JSON execution helper for Windows."""

from __future__ import annotations

import json
import subprocess
from typing import Any

from aegis.monitoring.logging_config import get_logger
from aegis.scanner.scanner import PermissionDeniedError

logger = get_logger("windows.powershell")

_PERMISSION_MARKERS = (
    "access is denied",
    "permission",
    "unauthorized",
    "not authorized",
    "privilege",
    "elevation",
)


def run_powershell_json(
    script: str,
    *,
    operation: str = "PowerShell collection",
    executable: str = "powershell.exe",
    timeout: float = 15.0,
) -> Any:
    """Execute a read-only PowerShell script and parse its JSON stdout.

    Raises:
        PermissionDeniedError: If stderr indicates insufficient privileges.
        TimeoutError: If the command exceeds `timeout` seconds.
        RuntimeError: If PowerShell fails, returns empty output, or invalid JSON.
    """
    logger.debug("Running PowerShell operation: %s", operation)
    try:
        proc = subprocess.run(
            [
                executable,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"PowerShell executable not found: {executable}") from exc
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"{operation} timed out after {timeout}s") from exc

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        lower = stderr.lower()
        if any(marker in lower for marker in _PERMISSION_MARKERS):
            raise PermissionDeniedError(operation, stderr or f"exit code {proc.returncode}")
        raise RuntimeError(f"{operation} failed: {stderr or f'exit code {proc.returncode}'}")

    raw = (proc.stdout or "").strip()
    if not raw:
        raise RuntimeError(f"{operation} returned empty output")

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{operation} returned invalid JSON: {exc}") from exc
