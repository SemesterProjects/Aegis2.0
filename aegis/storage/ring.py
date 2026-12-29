"""Bounded SQLite ring-buffer storage for offline UEM events."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Self

from aegis.uem import Event

_SCHEMA = """
CREATE TABLE IF NOT EXISTS uem_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp_utc TEXT NOT NULL,
    payload TEXT NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uem_events_delivered ON uem_events(delivered, sequence);
"""


class RingBuffer:
    """Thread-safe bounded SQLite ring buffer."""

    def __init__(self, database_path: str | Path, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be greater than zero")
        self._capacity = capacity
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(database_path), check_same_thread=False)
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def append(self, event: Event) -> None:
        event.validate()
        encoded = event.to_json()
        assert event.timestamp_utc is not None
        ts = event.timestamp_utc.astimezone(UTC).isoformat().replace("+00:00", "Z")
        created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO uem_events(event_id, timestamp_utc, payload, delivered, created_at)
                    VALUES (?, ?, ?, 0, ?)
                    """,
                    (event.event_id, ts, encoded, created_at),
                )
                self._conn.execute(
                    """
                    DELETE FROM uem_events
                    WHERE sequence IN (
                        SELECT sequence FROM uem_events
                        ORDER BY sequence DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (self._capacity,),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def pending(self, limit: int) -> list[Event]:
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT payload FROM uem_events
                WHERE delivered = 0
                ORDER BY sequence ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [Event.from_json(row[0]) for row in rows]

    def mark_delivered(self, event_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE uem_events SET delivered = 1 WHERE event_id = ?",
                (event_id,),
            )
            self._conn.commit()

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM uem_events").fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def open_ring_buffer(database_path: str | Path, capacity: int) -> RingBuffer:
    """Open or initialize a bounded SQLite UEM ring buffer."""
    return RingBuffer(database_path, capacity)
