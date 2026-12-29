# AEGIS

AEGIS is an enterprise endpoint security platform organized around two application surfaces:

- **Forge**: pre-deployment static and dynamic application security analysis.
- **Shield**: baseline and continuous endpoint security telemetry.

This project is implemented in **Python 3.11+** using standard library `dataclasses`, `sqlite3`, `re`, `queue`, and `threading`, with optional `grpcio`/`protobuf` support for TLS gRPC transport.

## Phase 1 layout

- `aegis/__main__.py`: AEGIS command entry point.
- `aegis/uem`: UEM v1.0 event types and validation.
- `aegis/agent`: host agent processing helpers, including CLI argument redaction.
- `aegis/storage`: bounded SQLite ring-buffer storage.

## Phase 2 layout

- `aegis/scanner`: scanner framework, UEM normalization, read-only Windows modules, and models.
- `aegis/scanner/windows.py`: Windows PowerShell/CIM provider adapters.

The baseline scanner modules collect system, account, process, service/startup, network, and security posture information. Privilege and collection failures are represented in UEM payload status fields.

## Phase 3 layout

- `aegis/collector`: continuous collector framework, UEM normalization, redaction/privacy pipeline, entropy, and ring-buffer enqueue.
- `aegis/collector/windows`: ETW/Minifilter provider protocols and mock event streams.

Phase 3 provides mockable telemetry collectors and does not activate live ETW or kernel hooks.

## Phase 4 layout

- `aegis/engine`: Dual-Path Fast/Slow engine, deterministic rules, and async batching.
- `aegis/transport`: gRPC/TLS transport contract, retry/backoff, fallback, and reconnect flushing.
- `aegis/backend`: Kafka/ClickHouse protocols plus in-memory ingestion and time-series mocks.
- `aegis/transport/proto/aegis.proto`: Protobuf event batch and acknowledgement contract.

Phase 4 test transports and backend adapters do not perform live blocking or deploy production infrastructure.

## Setup and test

```powershell
# Run the test suite (no third-party runtime dependencies required)
python -m pytest -v

# Run the entry point
python -m aegis

# Optional: install with gRPC support
pip install -e ".[grpc,dev]"
```

## Semester VIII – Phase 1 Endpoint Monitoring (`aegis/monitoring`)

Phase 1 implements the six baseline Windows scanners, central `ScannerManager`, OS-independent UEM snapshot/event normalization, and SQLite storage with SHA-256 hash-chain integrity:

```powershell
# List all 6 baseline scanners
python -m aegis.monitoring --list

# Run all 6 scanners, normalize, and store in SQLite (skipping slow signature lookups)
python -m aegis.monitoring --scanner all --fast --db aegis_monitoring.db

# Run a single scanner with custom signature timeout
python -m aegis.monitoring --scanner processes --signature-timeout 60
```

### Known Phase 1 Limitations
- **On-demand only**: Phase 1 performs baseline point-in-time scans; 24/7 continuous monitoring belongs to a later phase.
- **Unprimed CPU %**: `ProcessInfo.cpu_percent` typically reports `0.0` on a single unprimed `psutil.process_iter()` snapshot.
- **Windows `.lnk` shortcuts**: Startup folder scanning checks `.lnk` shortcut files directly and does not resolve internal `.lnk` target binaries.
- **Authenticode signature speed**: PowerShell `Get-AuthenticodeSignature` across many unique executables can exceed the default `30s` timeout on slower CPUs; repeated in-process scans reuse a SHA-256 signature cache, and `--fast` skips signature checks.
- **Windows `psutil.users()` metadata**: Active session `terminal`, `host`, and `pid` fields may be empty/`None` on Windows.

## Phase 2 – All 12 Baseline Scanners

```powershell
# List all 12 scanners
python -m aegis.monitoring --list

# Run all 12 scanners and save to SQLite
python -m aegis.monitoring --scanner all --fast --db aegis_monitoring.db
```

## Continuous Endpoint Monitoring & Windows Background Service

### Foreground Continuous Monitoring CLI

```powershell
# Bounded demo with health file and rotating logs
python -m aegis.monitoring.continuous --db aegis_monitoring.db --fast --fast-interval 15 --slow-interval 120 --max-cycles 2 --health-file health.json --log-file logs/aegis_monitor.log

# Inspect health JSON independently
python -m aegis.monitoring.continuous --status --health-file C:\ProgramData\AEGIS\health.json
```

### Windows Background Service (Administrator PowerShell)

Default service data directory: `C:\ProgramData\AEGIS\` (configurable via `service_config.json` or `AEGIS_DATA_DIR`).

```powershell
# 1. Install (auto-start on boot + crash recovery: 10s / 30s / 60s)
.\scripts\install_service.ps1 -StartNow

# 2. Start the service
Start-Service -Name AegisMonitorService

# 3. Check service status, health JSON, and recent logs
.\scripts\service_status.ps1

# 4. Stop the service gracefully
Stop-Service -Name AegisMonitorService

# 5. Restart the service
Restart-Service -Name AegisMonitorService

# 6. View rotating logs live
Get-Content C:\ProgramData\AEGIS\logs\aegis_monitor.log -Tail 30 -Wait

# 7. Check health JSON directly
Get-Content C:\ProgramData\AEGIS\health.json

# 8. Uninstall the service (add -RemoveData to also delete C:\ProgramData\AEGIS)
.\scripts\uninstall_service.ps1
```

### Practical Windows Service Testing Checklist
1. Run `.\scripts\install_service.ps1 -StartNow` in an **Administrator** PowerShell.
2. Confirm `Get-Service AegisMonitorService` shows `Status: Running` and `StartType: Automatic`.
3. Close the terminal, wait 1–2 cycles, then run `.\scripts\service_status.ps1` and verify `cycles_completed` increases and `logs\aegis_monitor.log` updates.
4. Test duplicate prevention: run `python -m aegis.monitoring.continuous --db C:\ProgramData\AEGIS\aegis_monitoring.db --fast` while the service is running; confirm exit code `2` (lock held).
5. Test graceful shutdown: run `Stop-Service AegisMonitorService`; confirm `health.json` shows `"state": "STOPPED"` and `verify_integrity()` returns `True`.
6. Test crash recovery: kill the service process (`Stop-Process -Id <pid> -Force`); wait ~10–15s and confirm SCM restarts it automatically.
7. Reboot Windows and confirm `AegisMonitorService` starts automatically without opening a terminal.
8. Uninstall cleanly when done with `.\scripts\uninstall_service.ps1`.
