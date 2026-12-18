package windows

import (
	"context"

	"github.com/aegis/aegis/pkg/collector"
)

type ETWProvider interface {
	ProcessEvents(context.Context) (<-chan collector.ProcessEvent, error)
	NetworkEvents(context.Context) (<-chan collector.NetworkEvent, error)
	RegistryEvents(context.Context) (<-chan collector.RegistryEvent, error)
	AuthEvents(context.Context) (<-chan collector.AuthEvent, error)
}

type MinifilterProvider interface {
	FileEvents(context.Context) (<-chan collector.FileEvent, error)
}

type MockProvider struct {
	Processes chan collector.ProcessEvent
	Networks  chan collector.NetworkEvent
	Registry  chan collector.RegistryEvent
	Auth      chan collector.AuthEvent
	Files     chan collector.FileEvent
}

func NewMockProvider(buffer int) *MockProvider {
	return &MockProvider{
		Processes: make(chan collector.ProcessEvent, buffer),
		Networks:  make(chan collector.NetworkEvent, buffer),
		Registry:  make(chan collector.RegistryEvent, buffer),
		Auth:      make(chan collector.AuthEvent, buffer),
		Files:     make(chan collector.FileEvent, buffer),
	}
}

func (p *MockProvider) ProcessEvents(context.Context) (<-chan collector.ProcessEvent, error) {
	return p.Processes, nil
}

func (p *MockProvider) NetworkEvents(context.Context) (<-chan collector.NetworkEvent, error) {
	return p.Networks, nil
}

func (p *MockProvider) RegistryEvents(context.Context) (<-chan collector.RegistryEvent, error) {
	return p.Registry, nil
}

func (p *MockProvider) AuthEvents(context.Context) (<-chan collector.AuthEvent, error) {
	return p.Auth, nil
}

func (p *MockProvider) FileEvents(context.Context) (<-chan collector.FileEvent, error) {
	return p.Files, nil
}
