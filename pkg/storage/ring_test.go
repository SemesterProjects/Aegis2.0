package storage

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/aegis/aegis/pkg/uem"
)

func testHost() uem.Host {
	return uem.Host{
		Hostname:     "host",
		IPAddress:    "127.0.0.1",
		OSType:       uem.OSWindows,
		OSVersion:    "11",
		Architecture: uem.ArchitectureX64,
	}
}

func TestRingBufferEvictsOldestAndMarksDelivered(t *testing.T) {
	ctx := context.Background()
	ring, err := OpenRingBuffer(filepath.Join(t.TempDir(), "aegis.db"), 3)
	if err != nil {
		t.Fatalf("OpenRingBuffer() error = %v", err)
	}
	defer ring.Close()

	for i := 0; i < 5; i++ {
		event, err := uem.NewEvent("agt-1", "tenant-1", "PROCESS_START", uem.ContinuousTelemetry, testHost(), map[string]int{"pid": i})
		if err != nil {
			t.Fatalf("NewEvent() error = %v", err)
		}
		if err := ring.Append(ctx, event); err != nil {
			t.Fatalf("Append() error = %v", err)
		}
	}
	count, err := ring.Count(ctx)
	if err != nil {
		t.Fatalf("Count() error = %v", err)
	}
	if count != 3 {
		t.Fatalf("Count() = %d, want 3", count)
	}

	pending, err := ring.Pending(ctx, 10)
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pending) != 3 {
		t.Fatalf("len(Pending()) = %d, want 3", len(pending))
	}
	if err := ring.MarkDelivered(ctx, pending[0].EventID); err != nil {
		t.Fatalf("MarkDelivered() error = %v", err)
	}
	pending, err = ring.Pending(ctx, 10)
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pending) != 2 {
		t.Fatalf("len(Pending()) after delivery = %d, want 2", len(pending))
	}
}

func TestRingBufferDeduplicatesEventID(t *testing.T) {
	ctx := context.Background()
	ring, err := OpenRingBuffer(filepath.Join(t.TempDir(), "aegis.db"), 10)
	if err != nil {
		t.Fatalf("OpenRingBuffer() error = %v", err)
	}
	defer ring.Close()

	event, err := uem.NewEvent("agt-1", "tenant-1", "FILE_MODIFY", uem.ContinuousTelemetry, testHost(), map[string]string{"path": "C:\\Windows\\System32\\drivers"})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := ring.Append(ctx, event); err != nil {
			t.Fatalf("Append %d error = %v", i, err)
		}
	}
	count, err := ring.Count(ctx)
	if err != nil {
		t.Fatalf("Count() error = %v", err)
	}
	if count != 1 {
		t.Fatalf("Count() = %d, want 1", count)
	}
}

func TestRingBufferRejectsInvalidCapacity(t *testing.T) {
	_, err := OpenRingBuffer(filepath.Join(t.TempDir(), "aegis.db"), 0)
	if err == nil {
		t.Fatal("OpenRingBuffer() returned nil error for zero capacity")
	}
}

func TestRingBufferRejectsInvalidEvent(t *testing.T) {
	ctx := context.Background()
	ring, err := OpenRingBuffer(filepath.Join(t.TempDir(), "aegis.db"), 10)
	if err != nil {
		t.Fatalf("OpenRingBuffer() error = %v", err)
	}
	defer ring.Close()

	event := uem.Event{EventID: "bad", Payload: []byte(`{}`)}
	err = ring.Append(ctx, event)
	if err == nil {
		t.Fatalf("%s: Append() returned nil, want validation error", fmt.Sprint("invalid event"))
	}
}
