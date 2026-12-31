package backend

import (
	"context"
	"sync"
	"testing"

	"github.com/aegis/aegis/pkg/uem"
)

type testKafka struct {
	mu      sync.RWMutex
	batches [][]uem.Event
}

func (m *testKafka) Produce(_ context.Context, events []uem.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, append([]uem.Event(nil), events...))
	return nil
}

func (m *testKafka) count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, batch := range m.batches {
		count += len(batch)
	}
	return count
}

type testClickHouse struct {
	mu     sync.RWMutex
	events []uem.Event
}

func (m *testClickHouse) Insert(_ context.Context, event uem.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *testClickHouse) QueryByEventType(_ context.Context, eventType string) ([]uem.Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]uem.Event, 0)
	for _, event := range m.events {
		if event.EventType == eventType {
			result = append(result, event)
		}
	}
	return result, nil
}

func (m *testClickHouse) count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.events)
}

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

func TestAdapterIngestWithTestBackends(t *testing.T) {
	ctx := context.Background()
	kafka := &testKafka{}
	clickhouse := &testClickHouse{}
	adapter := NewKafkaAdapter(kafka, clickhouse)
	events := []uem.Event{
		testEvent(t, "PROCESS_START"),
		testEvent(t, "FILE_MODIFY"),
	}
	if err := adapter.Ingest(ctx, events); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if kafka.count() != 2 {
		t.Fatalf("Kafka count = %d, want 2", kafka.count())
	}
	if clickhouse.count() != 2 {
		t.Fatalf("ClickHouse count = %d, want 2", clickhouse.count())
	}
	processes, err := clickhouse.QueryByEventType(ctx, "PROCESS_START")
	if err != nil {
		t.Fatalf("QueryByEventType() error = %v", err)
	}
	if len(processes) != 1 {
		t.Fatalf("PROCESS_START rows = %d, want 1", len(processes))
	}
}
