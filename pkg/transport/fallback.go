package transport

import (
	"context"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type RingBuffer interface {
	Append(context.Context, uem.Event) error
	Pending(context.Context, int) ([]uem.Event, error)
	MarkDelivered(context.Context, string) error
}

type FallbackTransport struct {
	client    Client
	buffer    RingBuffer
	connected bool
}

func NewFallbackTransport(client Client, buffer RingBuffer) *FallbackTransport {
	return &FallbackTransport{client: client, buffer: buffer}
}

func (t *FallbackTransport) Send(ctx context.Context, events []uem.Event) error {
	if err := t.Flush(ctx); err == nil {
		if err := t.client.Send(ctx, events); err == nil {
			t.connected = true
			for _, event := range events {
				_ = t.buffer.MarkDelivered(ctx, event.EventID)
			}
			return nil
		}
	}
	t.connected = false
	for _, event := range events {
		if err := t.buffer.Append(ctx, event); err != nil {
			return err
		}
	}
	return context.DeadlineExceeded
}

func (t *FallbackTransport) Flush(ctx context.Context) error {
	pending, err := t.buffer.Pending(ctx, 100)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	if err := t.client.Send(ctx, pending); err != nil {
		return err
	}
	for _, event := range pending {
		if err := t.buffer.MarkDelivered(ctx, event.EventID); err != nil {
			return err
		}
	}
	t.connected = true
	return nil
}

func (t *FallbackTransport) StartReconnect(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !t.connected {
					_ = t.Flush(ctx)
				}
			}
		}
	}()
}

func (t *FallbackTransport) Close() error {
	return t.client.Close()
}
