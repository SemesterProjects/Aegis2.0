package backend

import (
	"context"
	"sync"

	"github.com/aegis/aegis/pkg/uem"
)

type MockKafka struct {
	mu      sync.RWMutex
	Batches [][]uem.Event
}

func (m *MockKafka) Produce(_ context.Context, events []uem.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copyOfEvents := append([]uem.Event(nil), events...)
	m.Batches = append(m.Batches, copyOfEvents)
	return nil
}

func (m *MockKafka) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, batch := range m.Batches {
		count += len(batch)
	}
	return count
}

type MockClickHouse struct {
	mu     sync.RWMutex
	Events []uem.Event
}

func (m *MockClickHouse) Insert(_ context.Context, event uem.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Events = append(m.Events, event)
	return nil
}

func (m *MockClickHouse) QueryByEventType(_ context.Context, eventType string) ([]uem.Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]uem.Event, 0)
	for _, event := range m.Events {
		if event.EventType == eventType {
			result = append(result, event)
		}
	}
	return result, nil
}

func (m *MockClickHouse) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.Events)
}
