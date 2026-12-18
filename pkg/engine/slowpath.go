package engine

import (
	"context"
	"sync"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type SlowTransport interface {
	Send(context.Context, []uem.Event) error
}

type SlowPath struct {
	transport SlowTransport
	queue     chan uem.Event
	maxBatch  int
	flushRate time.Duration
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func NewSlowPath(transport SlowTransport, queueSize, maxBatch int, flushRate time.Duration) *SlowPath {
	if queueSize < 1 {
		queueSize = 1
	}
	if maxBatch < 1 {
		maxBatch = 1
	}
	if flushRate < time.Millisecond {
		flushRate = time.Millisecond
	}
	return &SlowPath{
		transport: transport,
		queue:     make(chan uem.Event, queueSize),
		maxBatch:  maxBatch,
		flushRate: flushRate,
	}
}

func (s *SlowPath) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(s.flushRate)
		defer ticker.Stop()
		batch := make([]uem.Event, 0, s.maxBatch)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			if err := s.transport.Send(runCtx, batch); err == nil {
				batch = batch[:0]
			}
		}
		for {
			select {
			case <-runCtx.Done():
				flush()
				return
			case event := <-s.queue:
				batch = append(batch, event)
				if len(batch) >= s.maxBatch {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
	}()
}

func (s *SlowPath) Enqueue(event uem.Event) bool {
	select {
	case s.queue <- event:
		return true
	default:
		return false
	}
}

func (s *SlowPath) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}
