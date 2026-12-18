package collector

import (
	"context"
	"fmt"
	"sync"
)

type PipelineOutput struct {
	Events []EventBatch
	Errors []error
}

type EventBatch struct {
	Source string
	Events []any
}

type Runtime struct {
	collectors []Collector
	pipeline   *Pipeline
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

func NewRuntime(pipeline *Pipeline, collectors ...Collector) *Runtime {
	return &Runtime{pipeline: pipeline, collectors: collectors}
}

func (r *Runtime) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.wg.Add(len(r.collectors))
	for _, item := range r.collectors {
		collector := item
		go func() {
			defer r.wg.Done()
			_ = collector.Start(runCtx, r.pipeline.Process)
		}()
	}
	return nil
}

func (r *Runtime) Stop(ctx context.Context) error {
	if r.cancel != nil {
		r.cancel()
	}
	var first error
	for _, collector := range r.collectors {
		if err := collector.Stop(ctx); err != nil && first == nil {
			first = fmt.Errorf("%s: %w", collector.Name(), err)
		}
	}
	r.wg.Wait()
	return first
}
