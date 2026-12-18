package transport

import (
	"context"
	"errors"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type Client interface {
	Send(context.Context, []uem.Event) error
	Close() error
}

type RetryConfig struct {
	Initial  time.Duration
	Max      time.Duration
	Attempts int
}

func (c RetryConfig) normalized() RetryConfig {
	if c.Initial < time.Millisecond {
		c.Initial = 10 * time.Millisecond
	}
	if c.Max < c.Initial {
		c.Max = c.Initial
	}
	if c.Attempts < 1 {
		c.Attempts = 3
	}
	return c
}

type RetryingClient struct {
	client Client
	config RetryConfig
}

func NewRetryingClient(client Client, config RetryConfig) *RetryingClient {
	return &RetryingClient{client: client, config: config.normalized()}
}

func (c *RetryingClient) Send(ctx context.Context, events []uem.Event) error {
	delay := c.config.Initial
	var last error
	for attempt := 0; attempt < c.config.Attempts; attempt++ {
		if err := c.client.Send(ctx, events); err == nil {
			return nil
		} else {
			last = err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < c.config.Max/2 {
			delay *= 2
		} else {
			delay = c.config.Max
		}
	}
	if last == nil {
		last = errors.New("transport send failed")
	}
	return last
}

func (c *RetryingClient) Close() error {
	return c.client.Close()
}
