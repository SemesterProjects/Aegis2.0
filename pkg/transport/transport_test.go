package transport

import (
	"context"
	"testing"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type memoryRing struct {
	events    []uem.Event
	delivered map[string]bool
}

func (m *memoryRing) Append(_ context.Context, event uem.Event) error {
	m.events = append(m.events, event)
	return nil
}

func (m *memoryRing) Pending(context.Context, int) ([]uem.Event, error) {
	result := make([]uem.Event, 0)
	for _, event := range m.events {
		if !m.delivered[event.EventID] {
			result = append(result, event)
		}
	}
	return result, nil
}

func (m *memoryRing) MarkDelivered(_ context.Context, eventID string) error {
	if m.delivered == nil {
		m.delivered = make(map[string]bool)
	}
	m.delivered[eventID] = true
	return nil
}

func testEvent(t *testing.T, id string) uem.Event {
	t.Helper()
	event, err := uem.NewEvent("agent-1", "tenant-1", "PROCESS_START", uem.ContinuousTelemetry, uem.Host{
		Hostname:     "host",
		OSType:       uem.OSWindows,
		OSVersion:    "11",
		Architecture: uem.ArchitectureX64,
	}, map[string]any{"id": id})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	return event
}

func TestFallbackAndReconnectFlush(t *testing.T) {
	ring := &memoryRing{delivered: make(map[string]bool)}
	mock := &MockGRPCClient{Connected: false}
	fallback := NewFallbackTransport(mock, ring)
	event := testEvent(t, "offline")

	if err := fallback.Send(context.Background(), []uem.Event{event}); err == nil {
		t.Fatal("Send() returned nil while disconnected")
	}
	pending, err := ring.Pending(context.Background(), 100)
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}

	mock.Connected = true
	if err := fallback.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if len(mock.Events) != 1 {
		t.Fatalf("mock transmitted events = %d, want 1", len(mock.Events))
	}
	pending, err = ring.Pending(context.Background(), 100)
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending after flush = %d, want 0", len(pending))
	}
}

func TestRetryBackoff(t *testing.T) {
	mock := &MockGRPCClient{Connected: false}
	client := NewRetryingClient(mock, RetryConfig{
		Initial:  time.Millisecond,
		Max:      4 * time.Millisecond,
		Attempts: 3,
	})
	if err := client.Send(context.Background(), []uem.Event{testEvent(t, "retry")}); err == nil {
		t.Fatal("Send() returned nil while disconnected")
	}
}
