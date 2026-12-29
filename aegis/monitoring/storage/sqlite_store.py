"""SQLite storage for normalized snapshots, events, run metadata, and SHA-256 hash chain."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

from aegis.monitoring.logging_config import get_logger
from aegis.monitoring.scanners.base import utc_now_iso
from aegis.monitoring.scanners.manager import ScanRunReport
from aegis.monitoring.storage.crypto import PayloadCipher
from aegis.monitoring.uem.canonical import CanonicalUEMEnvelope
from aegis.monitoring.uem.schema import (
    InventorySnapshot,
    MonitoringEvent,
    NormalizedBundle,
)

logger = get_logger("storage.sqlite")

GENESIS_HASH = "0" * 64

_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scan_runs (
    run_id TEXT PRIMARY KEY,
    source_os TEXT NOT NULL,
    hostname TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    overall_status TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS inventory_snapshots (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT UNIQUE NOT NULL,
    run_id TEXT NOT NULL,
    snapshot_type TEXT NOT NULL,
    source_os TEXT NOT NULL,
    source_module TEXT NOT NULL,
    hostname TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    warnings_json TEXT NOT NULL,
    error TEXT,
    reason_code TEXT,
    data_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES scan_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS monitoring_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    run_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_os TEXT NOT NULL,
    source_module TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    severity_score INTEGER NOT NULL,
    data_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES scan_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_chain (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    record_kind TEXT NOT NULL,
    record_id TEXT UNIQUE NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    pruned_at_utc TEXT
);

CREATE INDEX IF NOT EXISTS idx_runs_started ON scan_runs(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_run_id ON inventory_snapshots(run_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_type_ts ON inventory_snapshots(snapshot_type, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON monitoring_events(event_type, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON monitoring_events(severity_score DESC);

CREATE VIEW IF NOT EXISTS v_system_info AS
SELECT
    s.run_id,
    s.timestamp_utc,
    s.status,
    json_extract(s.data_json, '$.hostname') AS hostname,
    json_extract(s.data_json, '$.os_edition') AS os_edition,
    json_extract(s.data_json, '$.os_version') AS os_version,
    json_extract(s.data_json, '$.os_build') AS os_build,
    json_extract(s.data_json, '$.os_architecture') AS os_architecture,
    json_extract(s.data_json, '$.domain_or_workgroup') AS domain_or_workgroup,
    json_extract(s.data_json, '$.cpu.model') AS cpu_model,
    json_extract(s.data_json, '$.cpu.physical_cores') AS physical_cores,
    json_extract(s.data_json, '$.cpu.logical_cores') AS logical_cores,
    json_extract(s.data_json, '$.ram.total_bytes') AS ram_total_bytes,
    json_extract(s.data_json, '$.ram.available_bytes') AS ram_available_bytes,
    json_extract(s.data_json, '$.ram.percent_used') AS ram_percent_used,
    json_extract(s.data_json, '$.boot.uptime_human') AS uptime_human,
    json_extract(s.data_json, '$.boot.firmware_type') AS firmware_type,
    json_extract(s.data_json, '$.boot.secure_boot_enabled') AS secure_boot_enabled
FROM inventory_snapshots s
WHERE s.snapshot_type = 'SYSTEM_POSTURE';

CREATE VIEW IF NOT EXISTS v_user_accounts AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.username') AS username,
    json_extract(j.value, '$.user_id') AS user_id,
    json_extract(j.value, '$.enabled') AS enabled,
    json_extract(j.value, '$.is_admin') AS is_admin,
    json_extract(j.value, '$.domain') AS domain,
    json_extract(j.value, '$.groups') AS groups_json,
    json_extract(j.value, '$.password_required') AS password_required,
    json_extract(j.value, '$.lockout') AS lockout
FROM inventory_snapshots s, json_each(s.data_json, '$.accounts') j
WHERE s.snapshot_type = 'USER_ACCOUNT_INVENTORY';

CREATE VIEW IF NOT EXISTS v_processes AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.pid') AS pid,
    json_extract(j.value, '$.ppid') AS ppid,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.username') AS username,
    json_extract(j.value, '$.executable_path') AS executable_path,
    json_extract(j.value, '$.command_line') AS command_line,
    json_extract(j.value, '$.cpu_percent') AS cpu_percent,
    json_extract(j.value, '$.memory_rss_bytes') AS memory_rss_bytes,
    json_extract(j.value, '$.memory_percent') AS memory_percent,
    json_extract(j.value, '$.sha256') AS sha256,
    json_extract(j.value, '$.signature.status') AS signature_status,
    json_extract(j.value, '$.signature.publisher') AS publisher
FROM inventory_snapshots s, json_each(s.data_json, '$.processes') j
WHERE s.snapshot_type = 'PROCESS_INVENTORY';

CREATE VIEW IF NOT EXISTS v_services AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.display_name') AS display_name,
    json_extract(j.value, '$.status') AS status,
    json_extract(j.value, '$.start_type') AS start_type,
    json_extract(j.value, '$.service_account') AS service_account,
    json_extract(j.value, '$.pid') AS pid,
    json_extract(j.value, '$.executable_path') AS executable_path
FROM inventory_snapshots s, json_each(s.data_json, '$.services') j
WHERE s.snapshot_type = 'SERVICES_INVENTORY';

CREATE VIEW IF NOT EXISTS v_startup_entries AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.source') AS source,
    json_extract(j.value, '$.scope') AS scope,
    json_extract(j.value, '$.enabled') AS enabled,
    json_extract(j.value, '$.executable_exists') AS executable_exists,
    json_extract(j.value, '$.executable_path') AS executable_path,
    json_extract(j.value, '$.command') AS command,
    json_extract(j.value, '$.location') AS location,
    json_extract(j.value, '$.signature_status') AS signature_status,
    json_extract(j.value, '$.publisher') AS publisher
FROM inventory_snapshots s, json_each(s.data_json, '$.entries') j
WHERE s.snapshot_type = 'STARTUP_INVENTORY';

CREATE VIEW IF NOT EXISTS v_listening_ports AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.protocol') AS protocol,
    json_extract(j.value, '$.local_address') AS local_address,
    json_extract(j.value, '$.local_port') AS local_port,
    json_extract(j.value, '$.pid') AS pid
FROM inventory_snapshots s, json_each(s.data_json, '$.listening_ports') j
WHERE s.snapshot_type = 'NETWORK_POSTURE';

CREATE VIEW IF NOT EXISTS v_tcp_connections AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.local_address') AS local_address,
    json_extract(j.value, '$.local_port') AS local_port,
    json_extract(j.value, '$.remote_address') AS remote_address,
    json_extract(j.value, '$.remote_port') AS remote_port,
    json_extract(j.value, '$.state') AS state,
    json_extract(j.value, '$.pid') AS pid
FROM inventory_snapshots s, json_each(s.data_json, '$.tcp_connections') j
WHERE s.snapshot_type = 'NETWORK_POSTURE';

CREATE VIEW IF NOT EXISTS v_firewall_profiles AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS profile_name,
    json_extract(j.value, '$.enabled') AS enabled,
    json_extract(j.value, '$.default_inbound_action') AS default_inbound_action,
    json_extract(j.value, '$.default_outbound_action') AS default_outbound_action,
    json_extract(j.value, '$.log_file_name') AS log_file_name
FROM inventory_snapshots s, json_each(s.data_json, '$.profiles') j
WHERE s.snapshot_type = 'FIREWALL_POSTURE';

CREATE VIEW IF NOT EXISTS v_firewall_rules AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.display_name') AS display_name,
    json_extract(j.value, '$.direction') AS direction,
    json_extract(j.value, '$.action') AS action,
    json_extract(j.value, '$.enabled') AS enabled,
    json_extract(j.value, '$.protocol') AS protocol,
    json_extract(j.value, '$.local_port') AS local_port,
    json_extract(j.value, '$.remote_address') AS remote_address,
    json_extract(j.value, '$.is_overly_broad') AS is_overly_broad
FROM inventory_snapshots s, json_each(s.data_json, '$.rules') j
WHERE s.snapshot_type = 'FIREWALL_POSTURE';

CREATE VIEW IF NOT EXISTS v_security_config AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(s.data_json, '$.defender.status') AS defender_status,
    json_extract(s.data_json, '$.defender.realtime_protection') AS realtime_protection,
    json_extract(s.data_json, '$.defender.tamper_protection') AS tamper_protection,
    json_extract(s.data_json, '$.uac.level') AS uac_level,
    json_extract(s.data_json, '$.secure_boot_enabled') AS secure_boot_enabled,
    json_extract(s.data_json, '$.smartscreen.level') AS smartscreen_level
FROM inventory_snapshots s
WHERE s.snapshot_type = 'SECURITY_POSTURE';

CREATE VIEW IF NOT EXISTS v_file_system AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.extension') AS extension,
    json_extract(j.value, '$.path') AS path,
    json_extract(j.value, '$.size_bytes') AS size_bytes,
    json_extract(j.value, '$.is_executable_or_script') AS is_executable_or_script,
    json_extract(j.value, '$.is_hidden') AS is_hidden,
    json_extract(j.value, '$.sha256') AS sha256,
    json_extract(j.value, '$.signature_status') AS signature_status
FROM inventory_snapshots s, json_each(s.data_json, '$.files') j
WHERE s.snapshot_type = 'FILE_SYSTEM_INVENTORY';

CREATE VIEW IF NOT EXISTS v_scheduled_tasks AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.state') AS state,
    json_extract(j.value, '$.executable_path') AS executable_path,
    json_extract(j.value, '$.run_as_account') AS run_as_account,
    json_extract(j.value, '$.frequency') AS frequency,
    json_extract(j.value, '$.unusual_location') AS unusual_location
FROM inventory_snapshots s, json_each(s.data_json, '$.tasks') j
WHERE s.snapshot_type = 'SCHEDULED_TASKS_INVENTORY';

CREATE VIEW IF NOT EXISTS v_event_logs AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.event_id') AS event_id,
    json_extract(j.value, '$.log_name') AS log_name,
    json_extract(j.value, '$.provider') AS provider,
    json_extract(j.value, '$.severity') AS severity,
    json_extract(j.value, '$.timestamp_utc') AS event_timestamp_utc,
    json_extract(j.value, '$.message') AS message
FROM inventory_snapshots s, json_each(s.data_json, '$.events') j
WHERE s.snapshot_type = 'EVENT_LOG_INVENTORY';

CREATE VIEW IF NOT EXISTS v_installed_software AS
SELECT
    s.run_id,
    s.timestamp_utc,
    json_extract(j.value, '$.name') AS name,
    json_extract(j.value, '$.version') AS version,
    json_extract(j.value, '$.publisher') AS publisher,
    json_extract(j.value, '$.architecture') AS architecture,
    json_extract(j.value, '$.executable_exists') AS executable_exists,
    json_extract(j.value, '$.is_update') AS is_update,
    json_extract(j.value, '$.signature_status') AS signature_status
FROM inventory_snapshots s, json_each(s.data_json, '$.applications') j
WHERE s.snapshot_type = 'INSTALLED_SOFTWARE_INVENTORY';
"""


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_snapshot_payload(
    snapshot_id: str,
    snapshot_type: str,
    timestamp: str,
    status: str,
    data: Any,
) -> str:
    return json.dumps(
        {
            "snapshot_id": snapshot_id,
            "snapshot_type": snapshot_type,
            "timestamp": timestamp,
            "status": status,
            "data": data,
        },
        sort_keys=True,
    )


def _canonical_event_payload(
    event_id: str,
    event_type: str,
    timestamp: str,
    severity_score: int,
    data: Any,
) -> str:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "timestamp": timestamp,
            "severity_score": severity_score,
            "data": data,
        },
        sort_keys=True,
    )


def _compute_chain_hash(prev_hash: str, record_kind: str, record_id: str, payload_hash: str) -> str:
    material = f"{prev_hash}|{record_kind}|{record_id}|{payload_hash}"
    return _sha256_text(material)


class SQLiteMonitoringStore:
    """Thread-safe SQLite store with transactions, retention, and SHA-256 hash chain."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        cipher: PayloadCipher | None = None,
    ) -> None:
        self._db_path = str(database_path)
        self._cipher = cipher
        self._lock = threading.RLock()
        self._conn = self._open_connection()
        self._migrate()

    def _enc(self, value: str) -> str:
        return self._cipher.encrypt_text(value) if self._cipher is not None else value

    def _dec(self, value: str) -> str:
        if self._cipher is not None:
            return self._cipher.decrypt_text(value)
        if value.startswith("ENC:v1:"):
            from aegis.monitoring.storage.crypto import EncryptionKeyError

            raise EncryptionKeyError(
                "database contains encrypted records but no encryption key/cipher was provided"
            )
        return value

    def _open_connection(self) -> sqlite3.Connection:
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def reconnect(self) -> None:
        """Safely close and reopen the SQLite connection with FK enforcement."""
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = self._open_connection()
            self._migrate()
            logger.info("Reconnected SQLite monitoring store: %s", self._db_path)

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.execute("PRAGMA foreign_keys = ON")
            cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(evidence_chain)").fetchall()
            }
            if "pruned_at_utc" not in cols:
                self._conn.execute(
                    "ALTER TABLE evidence_chain ADD COLUMN pruned_at_utc TEXT"
                )
            for tbl in ("inventory_snapshots", "monitoring_events"):
                tcols = {
                    row["name"]
                    for row in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                }
                if "uem_envelope_json" not in tcols:
                    self._conn.execute(
                        f"ALTER TABLE {tbl} ADD COLUMN uem_envelope_json TEXT"
                    )
            self._conn.commit()

    def _last_chain_hash(self) -> str:
        row = self._conn.execute(
            "SELECT chain_hash FROM evidence_chain ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        return str(row["chain_hash"]) if row else GENESIS_HASH

    def _append_chain_entry(
        self,
        record_kind: str,
        record_id: str,
        canonical_payload: str,
        created_at: str,
    ) -> None:
        exists = self._conn.execute(
            "SELECT 1 FROM evidence_chain WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if exists is not None:
            return
        prev_hash = self._last_chain_hash()
        payload_hash = _sha256_text(canonical_payload)
        chain_hash = _compute_chain_hash(prev_hash, record_kind, record_id, payload_hash)
        self._conn.execute(
            """
            INSERT INTO evidence_chain(record_kind, record_id, payload_hash, prev_hash, chain_hash, created_at_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (record_kind, record_id, payload_hash, prev_hash, chain_hash, created_at),
        )

    def save_bundle(
        self,
        bundle: NormalizedBundle,
        report: ScanRunReport | None = None,
    ) -> None:
        """Persist a NormalizedBundle (snapshots + events + run metadata) in one transaction."""
        for snap in bundle.snapshots:
            snap.validate()
        for evt in bundle.events:
            evt.validate()

        now = utc_now_iso()
        with self._lock:
            try:
                self._conn.execute("BEGIN")

                if report is not None:
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO scan_runs(
                            run_id, source_os, hostname, started_at, completed_at,
                            duration_ms, overall_status, summary_json, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            report.run_id,
                            report.source_os,
                            bundle.hostname,
                            report.started_at,
                            report.completed_at,
                            report.duration_ms,
                            report.overall_status,
                            json.dumps(report.summary, sort_keys=True),
                            now,
                        ),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO scan_runs(
                            run_id, source_os, hostname, started_at, completed_at,
                            duration_ms, overall_status, summary_json, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            bundle.run_id,
                            bundle.source_os,
                            bundle.hostname,
                            bundle.timestamp,
                            bundle.timestamp,
                            0.0,
                            "OK",
                            json.dumps({"total": len(bundle.snapshots)}, sort_keys=True),
                            now,
                        ),
                    )

                canonical_by_id = {c.event_id: c for c in bundle.canonical_events}

                for snap in bundle.snapshots:
                    envelope = canonical_by_id.get(
                        snap.snapshot_id
                    ) or snap.to_canonical_envelope()
                    envelope_json = self._enc(envelope.to_prd_json())
                    data_json = self._enc(json.dumps(snap.data, sort_keys=True))
                    warnings_json = self._enc(json.dumps(snap.warnings))
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO inventory_snapshots(
                            snapshot_id, run_id, snapshot_type, source_os, source_module,
                            hostname, timestamp_utc, status, duration_ms, warnings_json,
                            error, reason_code, data_json, created_at_utc, uem_envelope_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            snap.snapshot_id,
                            snap.run_id or bundle.run_id,
                            snap.snapshot_type,
                            snap.source_os,
                            snap.source_module,
                            snap.hostname or bundle.hostname,
                            snap.timestamp,
                            snap.status,
                            snap.duration_ms,
                            warnings_json,
                            snap.error,
                            snap.reason_code,
                            data_json,
                            now,
                            envelope_json,
                        ),
                    )
                    if cur.rowcount > 0:
                        canonical = _canonical_snapshot_payload(
                            snap.snapshot_id,
                            snap.snapshot_type,
                            snap.timestamp,
                            snap.status,
                            snap.data,
                        )
                        self._append_chain_entry(
                            "INVENTORY_SNAPSHOT",
                            snap.snapshot_id,
                            canonical,
                            now,
                        )

                for evt in bundle.events:
                    envelope = canonical_by_id.get(
                        evt.event_id
                    ) or evt.to_canonical_envelope(hostname=bundle.hostname)
                    envelope_json = self._enc(envelope.to_prd_json())
                    data_json = self._enc(json.dumps(evt.data, sort_keys=True))
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO monitoring_events(
                            event_id, run_id, event_type, source_os, source_module,
                            timestamp_utc, severity_score, data_json, created_at_utc, uem_envelope_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            evt.event_id,
                            evt.run_id or bundle.run_id,
                            evt.event_type,
                            evt.source_os,
                            evt.source_module,
                            evt.timestamp,
                            evt.severity_score,
                            data_json,
                            now,
                            envelope_json,
                        ),
                    )
                    if cur.rowcount > 0:
                        canonical = _canonical_event_payload(
                            evt.event_id,
                            evt.event_type,
                            evt.timestamp,
                            evt.severity_score,
                            evt.data,
                        )
                        self._append_chain_entry(
                            "MONITORING_EVENT",
                            evt.event_id,
                            canonical,
                            now,
                        )

                self._conn.commit()
                logger.info(
                    "Saved run %s (%d snapshots, %d events) to %s",
                    bundle.run_id,
                    len(bundle.snapshots),
                    len(bundle.events),
                    self._db_path,
                )
            except Exception:
                self._conn.rollback()
                raise

    def get_snapshots(
        self,
        *,
        run_id: str | None = None,
        snapshot_type: str | None = None,
        limit: int = 100,
    ) -> list[InventorySnapshot]:
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        clauses: list[str] = []
        params: list[Any] = []
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        if snapshot_type is not None:
            clauses.append("snapshot_type = ?")
            params.append(snapshot_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM inventory_snapshots
                {where}
                ORDER BY sequence DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            InventorySnapshot(
                snapshot_id=row["snapshot_id"],
                run_id=row["run_id"],
                snapshot_type=row["snapshot_type"],
                source_os=row["source_os"],
                source_module=row["source_module"],
                hostname=row["hostname"],
                timestamp=row["timestamp_utc"],
                status=row["status"],
                duration_ms=float(row["duration_ms"]),
                warnings=json.loads(self._dec(row["warnings_json"])),
                error=row["error"],
                reason_code=row["reason_code"],
                data=json.loads(self._dec(row["data_json"])),
            )
            for row in rows
        ]

    def get_events(
        self,
        *,
        event_type: str | None = None,
        min_severity: int = 0,
        limit: int = 100,
    ) -> list[MonitoringEvent]:
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        clauses = ["severity_score >= ?"]
        params: list[Any] = [min_severity]
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        where = f"WHERE {' AND '.join(clauses)}"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM monitoring_events
                {where}
                ORDER BY sequence DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            MonitoringEvent(
                event_id=row["event_id"],
                run_id=row["run_id"],
                event_type=row["event_type"],
                source_os=row["source_os"],
                source_module=row["source_module"],
                timestamp=row["timestamp_utc"],
                severity_score=int(row["severity_score"]),
                data=json.loads(self._dec(row["data_json"])),
            )
            for row in rows
        ]

    def get_canonical_events(self, *, limit: int = 100) -> list[CanonicalUEMEnvelope]:
        """Return validated canonical PRD UEM envelopes (reconstructing legacy rows safely)."""
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        envelopes: list[CanonicalUEMEnvelope] = []
        with self._lock:
            snap_rows = self._conn.execute(
                "SELECT * FROM inventory_snapshots ORDER BY sequence DESC LIMIT ?",
                (limit,),
            ).fetchall()
            for row in snap_rows:
                raw_env = row["uem_envelope_json"] if "uem_envelope_json" in row.keys() else None  # noqa: SIM118
                if raw_env:
                    envelopes.append(CanonicalUEMEnvelope.from_prd_dict(json.loads(self._dec(raw_env))))
                else:
                    snap = InventorySnapshot(
                        snapshot_id=row["snapshot_id"],
                        run_id=row["run_id"],
                        snapshot_type=row["snapshot_type"],
                        source_os=row["source_os"],
                        source_module=row["source_module"],
                        hostname=row["hostname"],
                        timestamp=row["timestamp_utc"],
                        status=row["status"],
                        duration_ms=float(row["duration_ms"]),
                        warnings=json.loads(self._dec(row["warnings_json"])),
                        error=row["error"],
                        reason_code=row["reason_code"],
                        data=json.loads(self._dec(row["data_json"])),
                    )
                    envelopes.append(snap.to_canonical_envelope())

            evt_rows = self._conn.execute(
                "SELECT * FROM monitoring_events ORDER BY sequence DESC LIMIT ?",
                (limit,),
            ).fetchall()
            for row in evt_rows:
                raw_env = row["uem_envelope_json"] if "uem_envelope_json" in row.keys() else None  # noqa: SIM118
                if raw_env:
                    envelopes.append(CanonicalUEMEnvelope.from_prd_dict(json.loads(self._dec(raw_env))))
                else:
                    evt = MonitoringEvent(
                        event_id=row["event_id"],
                        run_id=row["run_id"],
                        event_type=row["event_type"],
                        source_os=row["source_os"],
                        source_module=row["source_module"],
                        timestamp=row["timestamp_utc"],
                        severity_score=int(row["severity_score"]),
                        data=json.loads(self._dec(row["data_json"])),
                    )
                    envelopes.append(evt.to_canonical_envelope())
        return envelopes

    def verify_integrity(self) -> tuple[bool, str]:
        """Verify the SHA-256 evidence hash chain and cross-check live payload hashes."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM evidence_chain ORDER BY sequence ASC"
            ).fetchall()
            expected_prev = GENESIS_HASH
            chained_snapshots: set[str] = set()
            chained_events: set[str] = set()

            for idx, row in enumerate(rows, start=1):
                if row["prev_hash"] != expected_prev:
                    return False, f"Broken prev_hash link at chain sequence {idx}"
                expected_chain = _compute_chain_hash(
                    row["prev_hash"],
                    row["record_kind"],
                    row["record_id"],
                    row["payload_hash"],
                )
                if row["chain_hash"] != expected_chain:
                    return False, f"Tampered chain_hash at chain sequence {idx}"

                record_kind = row["record_kind"]
                record_id = row["record_id"]
                is_pruned = bool(row["pruned_at_utc"]) if "pruned_at_utc" in row.keys() else False  # noqa: SIM118

                if record_kind == "INVENTORY_SNAPSHOT":
                    chained_snapshots.add(record_id)
                    snap = self._conn.execute(
                        "SELECT snapshot_id, snapshot_type, timestamp_utc, status, data_json "
                        "FROM inventory_snapshots WHERE snapshot_id = ?",
                        (record_id,),
                    ).fetchone()
                    if snap is None:
                        if not is_pruned:
                            return False, f"Missing INVENTORY_SNAPSHOT record {record_id} at chain sequence {idx}"
                    else:
                        actual_hash = _sha256_text(
                            _canonical_snapshot_payload(
                                snap["snapshot_id"],
                                snap["snapshot_type"],
                                snap["timestamp_utc"],
                                snap["status"],
                                json.loads(self._dec(snap["data_json"])),
                            )
                        )
                        if actual_hash != row["payload_hash"]:
                            return False, f"Tampered INVENTORY_SNAPSHOT payload for {record_id} at chain sequence {idx}"
                elif record_kind == "MONITORING_EVENT":
                    chained_events.add(record_id)
                    evt = self._conn.execute(
                        "SELECT event_id, event_type, timestamp_utc, severity_score, data_json "
                        "FROM monitoring_events WHERE event_id = ?",
                        (record_id,),
                    ).fetchone()
                    if evt is None:
                        if not is_pruned:
                            return False, f"Missing MONITORING_EVENT record {record_id} at chain sequence {idx}"
                    else:
                        actual_hash = _sha256_text(
                            _canonical_event_payload(
                                evt["event_id"],
                                evt["event_type"],
                                evt["timestamp_utc"],
                                int(evt["severity_score"]),
                                json.loads(self._dec(evt["data_json"])),
                            )
                        )
                        if actual_hash != row["payload_hash"]:
                            return False, f"Tampered MONITORING_EVENT payload for {record_id} at chain sequence {idx}"

                expected_prev = row["chain_hash"]

            # Detect untracked rows inserted directly without evidence_chain entries
            all_snaps = {
                r[0]
                for r in self._conn.execute("SELECT snapshot_id FROM inventory_snapshots").fetchall()
            }
            untracked_snaps = all_snaps - chained_snapshots
            if untracked_snaps:
                return False, f"Untracked INVENTORY_SNAPSHOT record(s): {len(untracked_snaps)}"

            all_evts = {
                r[0]
                for r in self._conn.execute("SELECT event_id FROM monitoring_events").fetchall()
            }
            untracked_evts = all_evts - chained_events
            if untracked_evts:
                return False, f"Untracked MONITORING_EVENT record(s): {len(untracked_evts)}"

            return True, f"Verified {len(rows)} evidence chain record(s)"

    def _mark_chain_pruned(self, record_ids: list[str], pruned_at: str) -> None:
        """Mark pruned record IDs in evidence_chain so historical links remain intact."""
        if not record_ids:
            return
        placeholders = ",".join("?" for _ in record_ids)
        self._conn.execute(
            f"""
            UPDATE evidence_chain
            SET pruned_at_utc = COALESCE(pruned_at_utc, ?)
            WHERE record_id IN ({placeholders})
            """,
            [pruned_at, *record_ids],
        )

    def enforce_max_runs(self, max_runs: int) -> int:
        """Retention helper: keep at most `max_runs` most recent scan runs and mark pruned evidence."""
        if max_runs <= 0:
            raise ValueError("max_runs must be greater than zero")
        with self._lock:
            old_runs = self._conn.execute(
                """
                SELECT run_id FROM scan_runs
                ORDER BY started_at DESC
                LIMIT -1 OFFSET ?
                """,
                (max_runs,),
            ).fetchall()
            if not old_runs:
                return 0
            run_ids = [row["run_id"] for row in old_runs]
            placeholders = ",".join("?" for _ in run_ids)
            pruned_at = utc_now_iso()
            try:
                self._conn.execute("BEGIN")
                snap_ids = [
                    r[0]
                    for r in self._conn.execute(
                        f"SELECT snapshot_id FROM inventory_snapshots WHERE run_id IN ({placeholders})",
                        run_ids,
                    ).fetchall()
                ]
                evt_ids = [
                    r[0]
                    for r in self._conn.execute(
                        f"SELECT event_id FROM monitoring_events WHERE run_id IN ({placeholders})",
                        run_ids,
                    ).fetchall()
                ]
                self._mark_chain_pruned(snap_ids + evt_ids, pruned_at)
                self._conn.execute(
                    f"DELETE FROM inventory_snapshots WHERE run_id IN ({placeholders})",
                    run_ids,
                )
                self._conn.execute(
                    f"DELETE FROM monitoring_events WHERE run_id IN ({placeholders})",
                    run_ids,
                )
                self._conn.execute(
                    f"DELETE FROM scan_runs WHERE run_id IN ({placeholders})",
                    run_ids,
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            return len(run_ids)

    def prune_older_than(self, days: int) -> int:
        """Retention helper: delete snapshots/events older than `days` days and mark pruned evidence."""
        if days < 0:
            raise ValueError("days must be non-negative")
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat().replace(
            "+00:00", "Z"
        )
        pruned_at = utc_now_iso()
        with self._lock:
            try:
                self._conn.execute("BEGIN")
                snap_ids = [
                    r[0]
                    for r in self._conn.execute(
                        "SELECT snapshot_id FROM inventory_snapshots WHERE timestamp_utc < ?",
                        (cutoff,),
                    ).fetchall()
                ]
                evt_ids = [
                    r[0]
                    for r in self._conn.execute(
                        "SELECT event_id FROM monitoring_events WHERE timestamp_utc < ?",
                        (cutoff,),
                    ).fetchall()
                ]
                self._mark_chain_pruned(snap_ids + evt_ids, pruned_at)
                cur1 = self._conn.execute(
                    "DELETE FROM inventory_snapshots WHERE timestamp_utc < ?",
                    (cutoff,),
                )
                cur2 = self._conn.execute(
                    "DELETE FROM monitoring_events WHERE timestamp_utc < ?",
                    (cutoff,),
                )
                self._conn.execute(
                    "DELETE FROM scan_runs WHERE completed_at < ?",
                    (cutoff,),
                )
                self._conn.commit()
                return (cur1.rowcount or 0) + (cur2.rowcount or 0)
            except Exception:
                self._conn.rollback()
                raise

    def stats(self) -> dict[str, Any]:
        with self._lock:
            runs = self._conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
            snaps = self._conn.execute("SELECT COUNT(*) FROM inventory_snapshots").fetchone()[0]
            events = self._conn.execute("SELECT COUNT(*) FROM monitoring_events").fetchone()[0]
            chain = self._conn.execute("SELECT COUNT(*) FROM evidence_chain").fetchone()[0]
        return {
            "scan_runs": int(runs),
            "inventory_snapshots": int(snaps),
            "monitoring_events": int(events),
            "evidence_chain_entries": int(chain),
        }

    def encrypt_existing_records(self) -> int:
        """Encrypt any plaintext records in-place using the active cipher."""
        if self._cipher is None:
            raise ValueError("cipher is required to encrypt existing records")
        updated = 0
        with self._lock:
            try:
                self._conn.execute("BEGIN")
                for row in self._conn.execute(
                    "SELECT snapshot_id, data_json, warnings_json, uem_envelope_json FROM inventory_snapshots"
                ).fetchall():
                    d = self._cipher.rotate_text(row["data_json"])
                    w = self._cipher.rotate_text(row["warnings_json"])
                    e = (
                        self._cipher.rotate_text(row["uem_envelope_json"])
                        if row["uem_envelope_json"]
                        else None
                    )
                    self._conn.execute(
                        "UPDATE inventory_snapshots SET data_json=?, warnings_json=?, uem_envelope_json=? WHERE snapshot_id=?",
                        (d, w, e, row["snapshot_id"]),
                    )
                    updated += 1
                for row in self._conn.execute(
                    "SELECT event_id, data_json, uem_envelope_json FROM monitoring_events"
                ).fetchall():
                    d = self._cipher.rotate_text(row["data_json"])
                    e = (
                        self._cipher.rotate_text(row["uem_envelope_json"])
                        if row["uem_envelope_json"]
                        else None
                    )
                    self._conn.execute(
                        "UPDATE monitoring_events SET data_json=?, uem_envelope_json=? WHERE event_id=?",
                        (d, e, row["event_id"]),
                    )
                    updated += 1
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return updated

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def open_monitoring_store(
    database_path: str | Path,
    *,
    cipher: PayloadCipher | None = None,
) -> SQLiteMonitoringStore:
    """Open or initialize the SQLite monitoring store."""
    return SQLiteMonitoringStore(database_path, cipher=cipher)
