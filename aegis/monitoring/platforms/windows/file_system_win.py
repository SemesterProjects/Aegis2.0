"""Windows adapter for Scanner 9: Allowlist-only File System Metadata Scanner.

Default allowlisted OS/security directories (never scans full disks,
C:\\Users\\Public, or personal user directories without explicit policy):
- C:\\Windows\\Temp
- C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from datetime import UTC, datetime

from aegis.collector.entropy import shannon_entropy
from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.platforms.windows.powershell import run_powershell_json
from aegis.monitoring.scanners.file_system import (
    EXECUTABLE_AND_SCRIPT_EXTENSIONS,
    FileMetadata,
    FileSystemData,
    is_path_in_allowlist,
)

logger = get_logger("windows.file_system")

_FILE_ATTRIBUTE_HIDDEN = 0x2
_FILE_ATTRIBUTE_SYSTEM = 0x4


def default_windows_allowed_dirs() -> list[str]:
    """Return the narrow default OS/security-only Windows directory allowlist."""
    return [
        r"C:\Windows\Temp",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    ]


def _compute_sha256_and_entropy(path: str, max_bytes: int) -> tuple[str, float | None]:
    try:
        if os.path.getsize(path) > max_bytes:
            return "", None
        digest = hashlib.sha256()
        sample = bytearray()
        with open(path, "rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
                if len(sample) < 65536:
                    sample.extend(chunk[: 65536 - len(sample)])
        entropy = round(shannon_entropy(bytes(sample)), 4) if sample else 0.0
        return digest.hexdigest(), entropy
    except OSError:
        return "", None


def _batch_file_signatures(paths: list[str], warnings: list[str]) -> dict[str, tuple[str, str]]:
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
        [PSCustomObject]@{{ path = $p; status = $status; publisher = $publisher }}
    }}
)
@($results) | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        raw = run_powershell_json(script, operation="File signature query", timeout=25.0)
    except Exception as exc:
        logger.warning("File signature lookup unavailable: %s", exc)
        warnings.append(f"File signature lookup unavailable: {exc}")
        return {}

    if isinstance(raw, dict):
        raw = [raw]
    elif not isinstance(raw, list):
        return {}

    out: dict[str, tuple[str, str]] = {}
    for item in raw:
        if isinstance(item, dict) and item.get("path"):
            out[str(item["path"]).lower()] = (
                str(item.get("status") or "UNAVAILABLE"),
                str(item.get("publisher") or ""),
            )
    return out


class WindowsFileSystemProvider:
    """Scans explicitly allowlisted Windows directories for file metadata."""

    source_os = "windows"

    def __init__(
        self,
        allowed_dirs: list[str] | None = None,
        *,
        include_signatures: bool = True,
        max_files: int = 300,
        max_hash_bytes: int = 20 * 1024 * 1024,
    ) -> None:
        self.allowed_dirs = (
            list(allowed_dirs)
            if allowed_dirs is not None
            else default_windows_allowed_dirs()
        )
        self.include_signatures = include_signatures
        self.max_files = max(1, max_files)
        self.max_hash_bytes = max(1, max_hash_bytes)

    def collect(self) -> FileSystemData:
        warnings: list[str] = []
        files: list[FileMetadata] = []
        sign_candidates: list[str] = []

        for root_dir in self.allowed_dirs:
            if len(files) >= self.max_files:
                warnings.append(f"File scan reached max_files limit ({self.max_files})")
                break
            if not os.path.isdir(root_dir):
                continue

            def _onerror(err: OSError, _root: str = root_dir) -> None:
                warnings.append(f"Directory access error in {_root}: {err}")

            for current_root, _, filenames in os.walk(root_dir, onerror=_onerror):
                if not is_path_in_allowlist(current_root, self.allowed_dirs):
                    continue
                for fname in filenames:
                    if len(files) >= self.max_files:
                        break
                    full_path = os.path.join(current_root, fname)
                    try:
                        st = os.stat(full_path)
                    except (PermissionError, OSError) as exc:
                        warnings.append(f"Stat failed for {full_path}: {exc}")
                        continue

                    _, ext = os.path.splitext(fname)
                    ext_lower = ext.lower()
                    is_exec = ext_lower in EXECUTABLE_AND_SCRIPT_EXTENSIONS
                    attrs = getattr(st, "st_file_attributes", 0)
                    is_hidden = bool(attrs & _FILE_ATTRIBUTE_HIDDEN)
                    is_system = bool(attrs & _FILE_ATTRIBUTE_SYSTEM)
                    sha256, entropy_score = (
                        _compute_sha256_and_entropy(full_path, self.max_hash_bytes)
                        if is_exec
                        else ("", None)
                    )
                    if is_exec and len(sign_candidates) < 50:
                        sign_candidates.append(full_path)

                    created_utc = (
                        datetime.fromtimestamp(st.st_ctime, tz=UTC)
                        .isoformat()
                        .replace("+00:00", "Z")
                    )
                    modified_utc = (
                        datetime.fromtimestamp(st.st_mtime, tz=UTC)
                        .isoformat()
                        .replace("+00:00", "Z")
                    )
                    files.append(
                        FileMetadata(
                            name=fname,
                            extension=ext_lower,
                            path=full_path,
                            size_bytes=int(st.st_size),
                            created_at_utc=created_utc,
                            modified_at_utc=modified_utc,
                            sha256=sha256,
                            entropy_score=entropy_score,
                            is_executable_or_script=is_exec,
                            is_hidden=is_hidden,
                            is_system=is_system,
                            permissions=stat.filemode(st.st_mode),
                        )
                    )

        if self.include_signatures and sign_candidates:
            sig_map = _batch_file_signatures(sign_candidates, warnings)
            for item in files:
                sig = sig_map.get(item.path.lower())
                if sig is not None:
                    item.signature_status, item.publisher = sig

        return FileSystemData(
            allowed_directories=list(self.allowed_dirs),
            files=files,
            total_files=len(files),
            hashed_files=sum(1 for f in files if f.sha256),
            executable_or_script_files=sum(1 for f in files if f.is_executable_or_script),
            hidden_files=sum(1 for f in files if f.is_hidden),
            warnings=warnings,
        )
