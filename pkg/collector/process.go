package collector

import "context"

type ProcessCollector struct {
	Events <-chan ProcessEvent
}

func (c *ProcessCollector) Name() string               { return "ProcessCollector" }
func (c *ProcessCollector) Stop(context.Context) error { return nil }
func (c *ProcessCollector) Start(ctx context.Context, emit func(RawEvent)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-c.Events:
			if !ok {
				return nil
			}
			severity := SeverityBenign
			if event.InjectionIndicator {
				severity = SeverityCritical
			}
			eventType := "PROCESS_START"
			if event.Action == "TERMINATE" {
				eventType = "PROCESS_TERMINATE"
			}
			emit(RawEvent{Type: eventType, Severity: severity, Payload: event})
		}
	}
}
