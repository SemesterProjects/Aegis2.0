package collector

import "context"

type RegistryCollector struct {
	Events <-chan RegistryEvent
}

func (c *RegistryCollector) Name() string               { return "RegistryCollector" }
func (c *RegistryCollector) Stop(context.Context) error { return nil }
func (c *RegistryCollector) Start(ctx context.Context, emit func(RawEvent)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-c.Events:
			if !ok {
				return nil
			}
			severity := SeverityBenign
			if event.Persistence {
				severity = SeverityMedium
			}
			emit(RawEvent{Type: "REGISTRY_MODIFY", Severity: severity, Payload: event})
		}
	}
}
