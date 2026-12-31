package transport

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aegis/aegis/pkg/uem"
	"google.golang.org/grpc"
)

func TestGRPCClientFailsExplicitlyUntilStreamingIsImplemented(t *testing.T) {
	client := &GRPCClient{conn: &grpc.ClientConn{}}
	if err := client.Send(context.Background(), []uem.Event{testEvent(t, "not-sent")}); err == nil {
		t.Fatal("Send() returned nil without a generated UEM streaming client")
	}
}

type testGRPCClient struct {
	mu        sync.Mutex
	connected bool
	events    []uem.Event
	onSend    func([]uem.Event) error
}

func (c *testGRPCClient) Send(_ context.Context, events []uem.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.connected {
		return fmt.Errorf("cloud transport disconnected")
	}
	if c.onSend != nil {
		if err := c.onSend(events); err != nil {
			return err
		}
	}
	c.events = append(c.events, events...)
	return nil
}

func (c *testGRPCClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.connected = false
	return nil
}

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
	client := &testGRPCClient{}
	fallback := NewFallbackTransport(client, ring)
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

	client.connected = true
	if err := fallback.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if len(client.events) != 1 {
		t.Fatalf("test transport delivered events = %d, want 1", len(client.events))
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
	transport := &testGRPCClient{}
	client := NewRetryingClient(transport, RetryConfig{
		Initial:  time.Millisecond,
		Max:      4 * time.Millisecond,
		Attempts: 3,
	})
	if err := client.Send(context.Background(), []uem.Event{testEvent(t, "retry")}); err == nil {
		t.Fatal("Send() returned nil while disconnected")
	}
}
