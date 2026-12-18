package collector

import "context"

type NetworkCollector struct {
	Events <-chan NetworkEvent
}

func (c *NetworkCollector) Name() string               { return "NetworkCollector" }
func (c *NetworkCollector) Stop(context.Context) error { return nil }
func (c *NetworkCollector) Start(ctx context.Context, emit func(RawEvent)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-c.Events:
			if !ok {
				return nil
			}
			eventType := "SOCKET_CONNECT"
			if event.Protocol == "DNS" || event.DNSQuery != "" {
				eventType = "DNS_QUERY"
			}
			emit(RawEvent{Type: eventType, Severity: SeverityBenign, Payload: event})
		}
	}
}
