"""Unit tests for Scanner 3: Process Scanner."""

from __future__ import annotations

import json
from dataclasses import dataclass

from aegis.monitoring.scanners.base import PermissionDeniedError, ScanStatus
from aegis.monitoring.scanners.processes import (
    ProcessesData,
    ProcessInfo,
    ProcessScanner,
    SignatureInfo,
)


@dataclass
class FakeProcessProvider:
    data: ProcessesData | None = None
    error: Exception | None = None
    source_os: str = "windows"

    def collect(self) -> ProcessesData:
        if self.error is not None:
            raise self.error
        assert self.data is not None
        return self.data


def _sample_data(warnings: list[str] | None = None) -> ProcessesData:
    procs = [
        ProcessInfo(
            pid=4012,
            ppid=1200,
            name="tool.exe",
            executable_path=r"C:\Tools\tool.exe",
            command_line='tool.exe --password=hunter2 -Token "my secret" --mode=safe',
            username=r"DESKTOP\Bhaktii",
            started_at_utc="2026-12-24T17:00:00Z",
            cpu_percent=1.5,
            memory_rss_bytes=24_000_000,
            memory_percent=0.3,
            sha256="a" * 64,
            signature=SignatureInfo(status="Valid", publisher="CN=Example Corp"),
        )
    ]
    return ProcessesData(
        processes=procs,
        total_processes=1,
        hashed_executables=1,
        signed_executables=1,
        warnings=warnings or [],
    )


def test_process_scanner_ok_and_redacts_secrets() -> None:
    scanner = ProcessScanner(FakeProcessProvider(data=_sample_data()))
    result = scanner.scan()

    assert result.scanner_name == "process_scanner"
    assert result.source_os == "windows"
    assert result.status == ScanStatus.OK
    assert result.data["total_processes"] == 1
    assert result.data["hashed_executables"] == 1
    assert result.data["signed_executables"] == 1

    proc = result.data["processes"][0]
    assert proc["command_line"] == "tool.exe --password=[REDACTED] -Token [REDACTED] --mode=safe"
    assert "hunter2" not in proc["command_line"]
    assert "my secret" not in proc["command_line"]
    assert proc["signature"]["status"] == "Valid"

    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["status"] == "OK"


def test_process_scanner_partial_with_warnings() -> None:
    provider = FakeProcessProvider(
        data=_sample_data(warnings=["Access denied for 3 protected system process(es)"])
    )
    result = ProcessScanner(provider).scan()

    assert result.status == ScanStatus.PARTIAL
    assert result.reason_code == "PARTIAL_COLLECTION"
    assert len(result.warnings) == 1


def test_process_scanner_permission_denied() -> None:
    provider = FakeProcessProvider(
        error=PermissionDeniedError("Process enumeration", "Access is denied")
    )
    result = ProcessScanner(provider).scan()

    assert result.status == ScanStatus.PERMISSION_DENIED
    assert result.reason_code == "PERMISSION_DENIED"


def test_process_scanner_unavailable_on_error() -> None:
    provider = FakeProcessProvider(error=RuntimeError("psutil failure"))
    result = ProcessScanner(provider).scan()

    assert result.status == ScanStatus.UNAVAILABLE
    assert result.reason_code == "COLLECTION_UNAVAILABLE"


def test_windows_process_provider_caches_signatures_by_sha256(
    monkeypatch,
    tmp_path,
) -> None:
    from types import SimpleNamespace

    from aegis.monitoring.platforms.windows import processes_win

    exe_file = tmp_path / "dummy.exe"
    exe_file.write_bytes(b"MZ-test-binary")

    class FakeProc:
        def __init__(self) -> None:
            self.info = {
                "pid": 999,
                "ppid": 1,
                "name": "dummy.exe",
                "exe": str(exe_file),
                "cmdline": [str(exe_file)],
                "username": "tester",
                "create_time": None,
                "cpu_percent": 0.0,
                "memory_info": SimpleNamespace(rss=1024),
                "memory_percent": 0.1,
            }

    monkeypatch.setattr(processes_win.psutil, "process_iter", lambda attrs=None: [FakeProc()])

    calls: list[list[str]] = []

    def fake_batch(paths: list[str], warnings: list[str], *, timeout: float = 30.0):
        calls.append(list(paths))
        assert timeout == 12.5
        return {
            p.lower(): SignatureInfo(status="Valid", publisher="CN=Test")
            for p in paths
        }

    monkeypatch.setattr(processes_win, "_batch_signatures", fake_batch)

    provider = processes_win.WindowsProcessProvider(
        include_signatures=True,
        signature_timeout=12.5,
        signature_cache={},
    )
    first = provider.collect()
    second = provider.collect()

    assert len(calls) == 1
    assert first.signed_executables == 1
    assert second.signed_executables == 1
