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
