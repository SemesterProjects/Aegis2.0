package collector

import "context"

type FileCollector struct {
	Events            <-chan FileEvent
	EntropyThreshold  float64
	VelocityThreshold float64
	CanaryPaths       []string
}

func (c *FileCollector) Name() string               { return "FileCollector" }
func (c *FileCollector) Stop(context.Context) error { return nil }
func (c *FileCollector) Start(ctx context.Context, emit func(RawEvent)) error {
	threshold := c.EntropyThreshold
	if threshold == 0 {
		threshold = 7.5
	}
	velocity := c.VelocityThreshold
	if velocity == 0 {
		velocity = 50
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-c.Events:
			if !ok {
				return nil
			}
			severity := SeverityBenign
			if event.EntropyScore >= threshold || event.WriteVelocity >= velocity || event.IsCanary {
				severity = SeverityCritical
			}
			eventType := "FILE_MODIFY"
			switch event.Action {
			case "CREATE":
				eventType = "FILE_CREATE"
			case "DELETE":
				eventType = "FILE_DELETE"
			}
			emit(RawEvent{Type: eventType, Severity: severity, Payload: event})
		}
	}
}
