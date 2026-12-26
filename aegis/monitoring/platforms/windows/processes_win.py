"""Windows adapter for Scanner 3: Process Scanner.

Uses `psutil` for process enumeration, Python `hashlib` for cached SHA-256
hashing of unique executable paths, `aegis.agent.redact_sensitive_arguments`
for command-line privacy, and a batched PowerShell `Get-AuthenticodeSignature`
query for digital signature/publisher metadata.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from datetime import UTC, datetime

import psutil

from aegis.agent import redact_sensitive_arguments
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.processes import (
    ProcessesData,
    ProcessInfo,
    SignatureInfo,
)

logger = get_logger("windows.processes")


def _compute_sha256(path: str) -> str:
    """Compute SHA-256 hex digest of an executable, returning '' if inaccessible."""
    if not path or not os.path.isfile(path):
        return ""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def _batch_signatures(
    paths: list[str],
    warnings: list[str],
    *,
    timeout: float = 30.0,
) -> dict[str, SignatureInfo]:
    """Query Authenticode signatures for unique executable paths in one PowerShell call."""
    if not paths:
        return {}
    encoded_paths = base64.b64encode(json.dumps(paths).encode("utf-8")).decode("ascii")
    script = f"""
$json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{encoded_paths}'))
$paths = $json | ConvertFrom-Json
$results = @(
    $paths | ForEach-Object {{
        $p = $_
        $status = 'UNAVAILABLE'
        $publisher = ''
        try {{
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $status = $sig.Status.ToString()
            if ($sig.SignerCertificate) {{ $publisher = [string]$sig.SignerCertificate.Subject }}
        }} catch {{}}
        [PSCustomObject]@{{
            path      = $p
            status    = $status
            publisher = $publisher
        }}
    }}
)
@($results) | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        raw = run_powershell_json(
            script,
            operation="Windows executable signature query",
            timeout=timeout,
        )
    except Exception as exc:
        logger.warning("Digital signature lookup unavailable: %s", exc)
        warnings.append(f"Digital signature lookup unavailable: {exc}")
        return {}

    if isinstance(raw, dict):
        raw = [raw]
    elif not isinstance(raw, list):
        return {}

    signatures: dict[str, SignatureInfo] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "")
        if p:
            signatures[p.lower()] = SignatureInfo(
                status=str(item.get("status") or "UNAVAILABLE"),
                publisher=str(item.get("publisher") or ""),
            )
    return signatures


_SHARED_SIGNATURE_CACHE: dict[str, SignatureInfo] = {}
_CACHE_LOCK = threading.RLock()


class WindowsProcessProvider:
    """Collects running Windows processes with hashes, signatures, and redaction.

    Note: `cpu_percent` from a single unprimed `psutil.process_iter()` snapshot
    typically reports `0.0` because psutil requires two samples over an interval
    to compute per-process CPU deltas.
    """

    source_os = "windows"

    def __init__(
        self,
        include_signatures: bool = True,
        signature_timeout: float = 30.0,
        signature_cache: dict[str, SignatureInfo] | None = None,
    ) -> None:
        self.include_signatures = include_signatures
        self.signature_timeout = max(1.0, float(signature_timeout))
        self._signature_cache = (
            signature_cache if signature_cache is not None else _SHARED_SIGNATURE_CACHE
        )

    def collect(self) -> ProcessesData:
        warnings: list[str] = []
        processes: list[ProcessInfo] = []
        hash_cache: dict[str, str] = {}
        unique_paths: dict[str, str] = {}
        access_denied_count = 0

        attrs = [
            "pid",
            "ppid",
            "name",
            "exe",
            "cmdline",
            "username",
            "create_time",
            "cpu_percent",
            "memory_info",
            "memory_percent",
        ]
        for proc in psutil.process_iter(attrs=attrs):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                ppid = int(info.get("ppid") or 0)
                name = str(info.get("name") or "")
                exe_path = str(info.get("exe") or "")
                cmdline_list = info.get("cmdline") or []
                raw_cmdline = " ".join(str(part) for part in cmdline_list) if cmdline_list else ""
                command_line = redact_sensitive_arguments(raw_cmdline) if raw_cmdline else ""
                username = str(info.get("username") or "")

                create_time = info.get("create_time")
                started_at = ""
                if create_time:
                    started_at = (
                        datetime.fromtimestamp(create_time, tz=UTC)
                        .isoformat()
                        .replace("+00:00", "Z")
                    )

                cpu_pct = info.get("cpu_percent")
                mem_info = info.get("memory_info")
                mem_rss = int(mem_info.rss) if mem_info is not None else None
                mem_pct = info.get("memory_percent")
                mem_pct_rounded = round(float(mem_pct), 2) if mem_pct is not None else None

                sha256 = ""
                if exe_path:
                    key = exe_path.lower()
                    if key not in hash_cache:
                        hash_cache[key] = _compute_sha256(exe_path)
                    sha256 = hash_cache[key]
                    if key not in unique_paths and os.path.isfile(exe_path):
                        unique_paths[key] = exe_path

                processes.append(
                    ProcessInfo(
                        pid=pid,
                        ppid=ppid,
                        name=name,
                        executable_path=exe_path,
                        command_line=command_line,
                        username=username,
                        started_at_utc=started_at,
                        cpu_percent=round(float(cpu_pct), 2) if cpu_pct is not None else None,
                        memory_rss_bytes=mem_rss,
                        memory_percent=mem_pct_rounded,
                        sha256=sha256,
                    )
                )
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                access_denied_count += 1
                continue

        if access_denied_count > 0:
            warnings.append(
                f"Access denied for {access_denied_count} protected system process(es)"
            )

        if self.include_signatures and unique_paths:
            uncached_paths: list[str] = []
            path_to_cache_key: dict[str, str] = {}
            with _CACHE_LOCK:
                for key, exe_path in unique_paths.items():
                    sha = hash_cache.get(key, "")
                    cache_key = f"sha256:{sha}" if sha else f"path:{key}"
                    path_to_cache_key[key] = cache_key
                    if cache_key not in self._signature_cache:
                        uncached_paths.append(exe_path)

            if uncached_paths:
                fetched = _batch_signatures(
                    uncached_paths,
                    warnings,
                    timeout=self.signature_timeout,
                )
                with _CACHE_LOCK:
                    for p_lower, sig in fetched.items():
                        ck = path_to_cache_key.get(p_lower, f"path:{p_lower}")
                        self._signature_cache[ck] = sig

            with _CACHE_LOCK:
                for proc_item in processes:
                    if proc_item.executable_path:
                        key = proc_item.executable_path.lower()
                        ck = path_to_cache_key.get(key, f"path:{key}")
                        cached_sig = self._signature_cache.get(ck)
                        if cached_sig is not None:
                            proc_item.signature = cached_sig

        hashed_count = sum(1 for p in processes if p.sha256)
        signed_count = sum(1 for p in processes if p.signature.status == "Valid")

        return ProcessesData(
            processes=processes,
            total_processes=len(processes),
            hashed_executables=hashed_count,
            signed_executables=signed_count,
            warnings=warnings,
        )
