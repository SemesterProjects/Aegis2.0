package collector

import "context"

type AuthCollector struct {
	Events <-chan AuthEvent
}

func (c *AuthCollector) Name() string               { return "AuthCollector" }
func (c *AuthCollector) Stop(context.Context) error { return nil }
func (c *AuthCollector) Start(ctx context.Context, emit func(RawEvent)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-c.Events:
			if !ok {
				return nil
			}
			severity := SeverityBenign
			if event.PrivilegeChange || event.TokenManipulation {
				severity = SeverityHigh
			}
			emit(RawEvent{Type: "AUTH_" + event.Action, Severity: severity, Payload: event})
		}
	}
}
