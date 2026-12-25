# AEGIS – Complete Setup, Run & Verification Guide (Windows)

This guide explains how to set up, run, and verify the complete **AEGIS Python Endpoint Monitoring Module** — including all **12 Windows baseline scanners**, **UEM normalization**, **SQLite evidence storage (SHA-256 hash chain)**, **Continuous Monitoring**, and the **24/7 Windows Background Service**.

---

## 1. Prerequisites

- **OS**: Windows 10 / Windows 11 (64-bit)
- **Python**: Python `3.11+` (check with `python --version`)
- **Editor (Recommended)**: VS Code + **SQLite Viewer** extension (by Florian Klampfer) to view database tables visually
- **Privileges**:
  - Standard PowerShell works for setup, tests, and most scanners.
  - **Run PowerShell as Administrator** for full `firewall_scanner`, `Security` event logs, `BitLocker` status, and Windows Service install/start/stop/uninstall.

---

## 2. Clone & Install Dependencies

Open **PowerShell** and run:

```powershell
# 1. Clone the repository (or pull the latest branch after merging the PR)
git clone <your-repo-url>
cd Aegis2.0

# 2. If reviewing before merge, switch to the PR branch:
# git fetch origin
# git checkout feat/python-monitoring-windows-service

# 3. Verify Python version (3.11+ required)
python --version

# 4. Install dependencies
python -m pip install psutil pytest pywin32
```

---

## 3. Run All Automated Tests

```powershell
python -m pytest -v
```

**What to expect:** All automated tests pass (covers all 12 scanners, `ScannerManager`, UEM normalization, SQLite tamper/rollback/retention/foreign-key tests, secret redaction, continuous monitoring, duplicate-instance lock, rotating logs, SQLite reconnect, and service lifecycle).

---

## 4. List & Run the 12 Baseline Scanners

### List all registered scanners
```powershell
python -m aegis.monitoring --list
```

Expected list:
1. `system_info_scanner`
2. `user_account_scanner`
3. `process_scanner`
4. `services_scanner`
5. `startup_scanner`
6. `network_scanner`
7. `firewall_scanner`
8. `security_config_scanner`
9. `file_system_scanner`
10. `scheduled_tasks_scanner`
11. `event_log_scanner`
12. `installed_software_scanner`

### Run any individual scanner
```powershell
python -m aegis.monitoring --scanner system_info
python -m aegis.monitoring --scanner user_accounts
python -m aegis.monitoring --scanner processes --fast
python -m aegis.monitoring --scanner services
python -m aegis.monitoring --scanner startup --fast
python -m aegis.monitoring --scanner network
python -m aegis.monitoring --scanner firewall          # Admin recommended
python -m aegis.monitoring --scanner security          # Admin recommended for BitLocker
python -m aegis.monitoring --scanner filesystem --fast
python -m aegis.monitoring --scanner tasks
python -m aegis.monitoring --scanner events            # Admin recommended for Security log
python -m aegis.monitoring --scanner software --fast
```

### Run all 12 scanners & save to SQLite
```powershell
python -m aegis.monitoring --scanner all --fast --db aegis_monitoring.db
```

### Optional flags
- `--fast` — Skips PowerShell Authenticode signature checks (much faster on laptops).
- `--signature-timeout 60` — Sets timeout (seconds) for batched process signature lookup.
- `--quiet` — Suppresses `INFO` logs and prints clean JSON only.
- `--db <path>` — Normalizes results into UEM snapshots/events and stores them in SQLite with SHA-256 hash-chain integrity.

### Save full JSON report to inspect in VS Code
```powershell
python -m aegis.monitoring --scanner all --fast --db aegis_monitoring.db --quiet | Out-File -Encoding utf8 scan_result.json
```
*(Delete `scan_result.json` before committing to Git so you don't commit local scan data.)*

---

## 5. View Stored Results & Verify SHA-256 Evidence Integrity

### Option A: Quick terminal summary + integrity check
```powershell
python -c "from aegis.monitoring.storage import open_monitoring_store; s = open_monitoring_store('aegis_monitoring.db'); print('STATS:', s.stats()); print('SNAPSHOTS:', [(x.snapshot_type, x.status) for x in s.get_snapshots()]); print('EVENTS:', [(e.event_type, e.severity_score) for e in s.get_events()]); print('INTEGRITY:', s.verify_integrity()); s.close()"
```

**What to expect:**
- `STATS`: counts for `scan_runs`, `inventory_snapshots`, `monitoring_events`, `evidence_chain_entries`
- `INTEGRITY`: `(True, 'Verified N evidence chain record(s)')`

### Option B: Visual Table View in VS Code (Best for Demo/Viva)
1. Open VS Code Extensions (`Ctrl+Shift+X`).
2. Install **SQLite Viewer** (by Florian Klampfer).
3. Click **`aegis_monitoring.db`** in the left Explorer (or `C:\ProgramData\AEGIS\aegis_monitoring.db` when running as a Windows Service).
4. Explore:
   - **4 Core Tables**: `scan_runs`, `inventory_snapshots`, `monitoring_events`, `evidence_chain`
   - **14 Read-Only Views** (clean rows & columns):
     - `v_system_info`, `v_user_accounts`, `v_processes`, `v_services`, `v_startup_entries`, `v_listening_ports`, `v_tcp_connections`
     - `v_firewall_profiles`, `v_firewall_rules`, `v_security_config`, `v_file_system`, `v_scheduled_tasks`, `v_event_logs`, `v_installed_software`

---

## 6. Run Continuous Monitoring (Foreground Mode)

### Safe 2-cycle demo with health JSON
```powershell
python -m aegis.monitoring.continuous --db aegis_monitoring.db --fast --max-cycles 2 --health-file health.json
```

### Continuous foreground monitoring (press `Ctrl+C` to stop gracefully)
```powershell
python -m aegis.monitoring.continuous --db aegis_monitoring.db --fast --fast-interval 30 --slow-interval 300 --health-file health.json --log-file logs/aegis_monitor.log
```

### Check health JSON independently
```powershell
python -m aegis.monitoring.continuous --status --health-file health.json
```

---

## 7. Run as a 24/7 Windows Background Service

Open **PowerShell as Administrator** inside the `Aegis2.0` folder.

*(We use `-ExecutionPolicy Bypass` once per command so your permanent Windows PowerShell security policy is never changed.)*

### 1. Install & Start (Auto-start on boot + Crash Recovery)
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_service.ps1 -StartNow
```
Default service paths:
- Database: `C:\ProgramData\AEGIS\aegis_monitoring.db`
- Config: `C:\ProgramData\AEGIS\service_config.json`
- Health JSON: `C:\ProgramData\AEGIS\health.json`
- Rotating Logs: `C:\ProgramData\AEGIS\logs\aegis_monitor.log` (`5 MB × 5 backups`)

### 2. Check Service Status, Health & Recent Logs
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\service_status.ps1
```

### 3. Watch Live Rotating Logs
```powershell
Get-Content C:\ProgramData\AEGIS\logs\aegis_monitor.log -Tail 30 -Wait
```

### 4. Verify Service SQLite DB & SHA-256 Hash Chain
```powershell
python -c "from aegis.monitoring.storage import open_monitoring_store; s = open_monitoring_store(r'C:\ProgramData\AEGIS\aegis_monitoring.db'); print(s.stats()); print(s.verify_integrity()); s.close()"
```

### 5. Stop / Restart the Service
```powershell
Stop-Service -Name AegisMonitorService
Start-Service -Name AegisMonitorService
Restart-Service -Name AegisMonitorService
```

### 6. Uninstall the Service (Safe Cleanup)
```powershell
# Remove service only (keeps collected SQLite evidence DB)
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall_service.ps1

# Remove service AND delete C:\ProgramData\AEGIS\
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall_service.ps1 -RemoveData
```

---

## 8. Safety & Privacy Guarantees

- **Read-only monitoring** — never modifies Defender, Firewall, UAC, Registry, Startup entries, or user files.
- **No sensitive content collected** — never collects passwords, password hashes, keystrokes, emails, browser history, or personal document contents.
- **Secret redaction** — masks `--password`, `-p`, `-token`, `--api-key`, `--private-key`, `/pass:`, `Bearer`, `Basic`, URL credentials, and inline `API_KEY=` / `PASSWORD=` values with `[REDACTED]`.
- **Allowlist-only file scanning** — scans only approved system/temp/startup folders (`max_files=300`), never full disks.
- **Low resource footprint** — verified live at ~`31–34 MB` RAM under Administrator PowerShell.

---

## 9. Known Limitations

- Continuous monitoring currently uses **tiered polling** (`fast=30s`, `slow=300s`), not live kernel ETW/Minifilter hooks.
- Without Administrator privileges, `firewall_scanner`, `Security` event logs, and `BitLocker` report `PERMISSION_DENIED` / `PARTIAL` safely instead of crashing.
- `ProcessInfo.cpu_percent` is `0.0` on a single unprimed `psutil.process_iter()` snapshot.
- Startup folder scanning checks `.lnk` shortcut files directly without parsing internal `.lnk` target binaries.
- First-run cold-cache Authenticode signature verification across many executables can be slow; use `--fast` or `--signature-timeout`.
