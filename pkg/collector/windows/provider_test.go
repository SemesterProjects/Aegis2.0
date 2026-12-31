package windows

import (
	"context"
	"testing"

	"github.com/aegis/aegis/pkg/collector"
)

type testProvider struct {
	processes chan collector.ProcessEvent
	networks  chan collector.NetworkEvent
	registry  chan collector.RegistryEvent
	auth      chan collector.AuthEvent
	files     chan collector.FileEvent
}

func newTestProvider(buffer int) *testProvider {
	return &testProvider{
		processes: make(chan collector.ProcessEvent, buffer),
		networks:  make(chan collector.NetworkEvent, buffer),
		registry:  make(chan collector.RegistryEvent, buffer),
		auth:      make(chan collector.AuthEvent, buffer),
		files:     make(chan collector.FileEvent, buffer),
	}
}

func (p *testProvider) ProcessEvents(context.Context) (<-chan collector.ProcessEvent, error) {
	return p.processes, nil
}

func (p *testProvider) NetworkEvents(context.Context) (<-chan collector.NetworkEvent, error) {
	return p.networks, nil
}

func (p *testProvider) RegistryEvents(context.Context) (<-chan collector.RegistryEvent, error) {
	return p.registry, nil
}

func (p *testProvider) AuthEvents(context.Context) (<-chan collector.AuthEvent, error) {
	return p.auth, nil
}

func (p *testProvider) FileEvents(context.Context) (<-chan collector.FileEvent, error) {
	return p.files, nil
}

func TestTestProviderStreams(t *testing.T) {
	ctx := context.Background()
	provider := newTestProvider(4)

	processes, err := provider.ProcessEvents(ctx)
	if err != nil {
		t.Fatalf("ProcessEvents() error = %v", err)
	}
	provider.processes <- collector.ProcessEvent{PID: 10, PPID: 1, Action: "START"}
	process := <-processes
	if process.PID != 10 {
		t.Fatalf("PID = %d, want 10", process.PID)
	}

	files, err := provider.FileEvents(ctx)
	if err != nil {
		t.Fatalf("FileEvents() error = %v", err)
	}
	provider.files <- collector.FileEvent{Action: "MODIFY", Path: `C:\Windows\Temp\a`, EntropyScore: 7.9}
	file := <-files
	if file.Action != "MODIFY" {
		t.Fatalf("file action = %q", file.Action)
	}
}
