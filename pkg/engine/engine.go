package engine

import (
	"context"

	"github.com/aegis/aegis/pkg/uem"
)

type DualPathEngine struct {
	fast *FastPath
	slow *SlowPath
}

func NewDualPathEngine(fast *FastPath, slow *SlowPath) *DualPathEngine {
	return &DualPathEngine{fast: fast, slow: slow}
}

func (e *DualPathEngine) Start(ctx context.Context) {
	if e.slow != nil {
		e.slow.Start(ctx)
	}
}

func (e *DualPathEngine) Process(event uem.Event) ([]Alert, bool) {
	alerts := e.fast.Evaluate(event)
	queued := e.slow != nil && e.slow.Enqueue(event)
	return alerts, queued
}

func (e *DualPathEngine) Stop() {
	if e.slow != nil {
		e.slow.Stop()
	}
}
