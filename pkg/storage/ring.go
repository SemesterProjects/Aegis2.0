package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aegis/aegis/pkg/uem"
	_ "modernc.org/sqlite"
)

type RingBuffer struct {
	db       *sql.DB
	capacity int
}

func OpenRingBuffer(databasePath string, capacity int) (*RingBuffer, error) {
	if capacity <= 0 {
		return nil, errors.New("capacity must be greater than zero")
	}
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	ring := &RingBuffer{db: db, capacity: capacity}
	if err := ring.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return ring, nil
}

func (r *RingBuffer) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS uem_events (
	sequence INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT UNIQUE NOT NULL,
	timestamp_utc TEXT NOT NULL,
	payload TEXT NOT NULL,
	delivered INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uem_events_delivered ON uem_events(delivered, sequence);`
	if _, err := r.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("migrate SQLite ring buffer: %w", err)
	}
	return nil
}

func (r *RingBuffer) Append(ctx context.Context, event uem.Event) error {
	if err := event.Validate(); err != nil {
		return err
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal UEM event: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
INSERT OR IGNORE INTO uem_events(event_id, timestamp_utc, payload, delivered, created_at)
VALUES (?, ?, ?, 0, ?)`,
		event.EventID, event.TimestampUTC.Format(time.RFC3339Nano), encoded, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("append UEM event: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
DELETE FROM uem_events
WHERE sequence IN (
	SELECT sequence FROM uem_events
	ORDER BY sequence DESC
	LIMIT -1 OFFSET ?
)`, r.capacity)
	if err != nil {
		return fmt.Errorf("trim UEM ring buffer: %w", err)
	}
	return tx.Commit()
}

func (r *RingBuffer) Pending(ctx context.Context, limit int) ([]uem.Event, error) {
	if limit <= 0 {
		return nil, errors.New("limit must be greater than zero")
	}
	rows, err := r.db.QueryContext(ctx, `
SELECT payload FROM uem_events
WHERE delivered = 0
ORDER BY sequence ASC
LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query pending UEM events: %w", err)
	}
	defer rows.Close()

	var events []uem.Event
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var event uem.Event
		if err := json.Unmarshal(payload, &event); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (r *RingBuffer) MarkDelivered(ctx context.Context, eventID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE uem_events SET delivered = 1 WHERE event_id = ?`, eventID)
	if err != nil {
		return fmt.Errorf("mark UEM event delivered: %w", err)
	}
	return nil
}

func (r *RingBuffer) Count(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM uem_events`).Scan(&count)
	return count, err
}

func (r *RingBuffer) Close() error {
	return r.db.Close()
}
