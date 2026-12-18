package backend

import (
	"context"
	"testing"

	"github.com/aegis/aegis/pkg/uem"
)

func testEvent(t *testing.T, eventType string) uem.Event {
	t.Helper()
	event, err := uem.NewEvent("agent-1", "tenant-1", eventType, uem.ContinuousTelemetry, uem.Host{
		Hostname:     "host",
		OSType:       uem.OSWindows,
		OSVersion:    "11",
		Architecture: uem.ArchitectureX64,
	}, map[string]any{"ok": true})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	return event
}

func TestEndToEndKafkaAndClickHouseMocks(t *testing.T) {
	ctx := context.Background()
	kafka := &MockKafka{}
	clickhouse := &MockClickHouse{}
	adapter := NewKafkaAdapter(kafka, clickhouse)
	events := []uem.Event{
		testEvent(t, "PROCESS_START"),
		testEvent(t, "FILE_MODIFY"),
	}
	if err := adapter.Ingest(ctx, events); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if kafka.Count() != 2 {
		t.Fatalf("Kafka count = %d, want 2", kafka.Count())
	}
	if clickhouse.Count() != 2 {
		t.Fatalf("ClickHouse count = %d, want 2", clickhouse.Count())
	}
	processes, err := clickhouse.QueryByEventType(ctx, "PROCESS_START")
	if err != nil {
		t.Fatalf("QueryByEventType() error = %v", err)
	}
	if len(processes) != 1 {
		t.Fatalf("PROCESS_START rows = %d, want 1", len(processes))
	}
}
