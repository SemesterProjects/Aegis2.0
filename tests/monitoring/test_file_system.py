"""Unit tests for Scanner 9: File System Metadata Scanner."""

from __future__ import annotations

from pathlib import Path

from aegis.monitoring.platforms.windows.file_system_win import WindowsFileSystemProvider
from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.file_system import (
    FileSystemData,
    FileSystemScanner,
    is_path_in_allowlist,
)


def test_is_path_in_allowlist(tmp_path: Path) -> None:
    allowed = [str(tmp_path / "safe")]
    assert is_path_in_allowlist(str(tmp_path / "safe" / "a.exe"), allowed) is True
    assert is_path_in_allowlist(str(tmp_path / "safe_other" / "a.exe"), allowed) is False
    assert is_path_in_allowlist(str(tmp_path / "Documents" / "secret.docx"), allowed) is False


def test_windows_file_system_provider_scans_only_allowlist(tmp_path: Path) -> None:
    safe_dir = tmp_path / "allowed"
    safe_dir.mkdir()
    exe_file = safe_dir / "helper.exe"
    exe_file.write_bytes(b"MZ-dummy-exe")
    txt_file = safe_dir / "readme.txt"
    txt_file.write_text("hello", encoding="utf-8")

    # Outside allowlist should never be touched
    private_dir = tmp_path / "Documents"
    private_dir.mkdir()
    (private_dir / "private.docx").write_text("secret", encoding="utf-8")

    provider = WindowsFileSystemProvider(
        allowed_dirs=[str(safe_dir)],
        include_signatures=False,
    )
    res = FileSystemScanner(provider).scan()
    assert res.status == ScanStatus.OK
    assert res.data["total_files"] == 2
    assert res.data["executable_or_script_files"] == 1
    assert res.data["hashed_files"] == 1
    names = {f["name"]: f for f in res.data["files"]}
    assert len(names["helper.exe"]["sha256"]) == 64
    assert names["readme.txt"]["sha256"] == ""
    assert "private.docx" not in names


def test_file_system_scanner_empty_and_errors(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    res = FileSystemScanner(
        WindowsFileSystemProvider(allowed_dirs=[str(empty_dir)], include_signatures=False)
    ).scan()
    assert res.status == ScanStatus.OK
    assert res.data["total_files"] == 0

    class DeniedProvider:
        source_os = "windows"

        def collect(self) -> FileSystemData:
            raise PermissionDeniedError("FS", "Access is denied")

    assert FileSystemScanner(DeniedProvider()).scan().status == ScanStatus.PERMISSION_DENIED


def test_default_windows_allowlist_excludes_users_public() -> None:
    from aegis.monitoring.platforms.windows.file_system_win import default_windows_allowed_dirs

    defaults = default_windows_allowed_dirs()
    lowered = [d.lower() for d in defaults]
    assert all("users\\public" not in d for d in lowered)
    assert all("appdata" not in d for d in lowered)
    assert r"c:\windows\temp" in lowered
