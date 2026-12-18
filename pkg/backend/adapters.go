package backend

import (
	"context"

	"github.com/aegis/aegis/pkg/uem"
)

type KafkaAdapter struct {
	producer KafkaProducer
	store    ClickHouseStore
}

func NewKafkaAdapter(producer KafkaProducer, store ClickHouseStore) *KafkaAdapter {
	return &KafkaAdapter{producer: producer, store: store}
}

func (a *KafkaAdapter) Ingest(ctx context.Context, events []uem.Event) error {
	if err := a.producer.Produce(ctx, events); err != nil {
		return err
	}
	if a.store == nil {
		return nil
	}
	for _, event := range events {
		if err := a.store.Insert(ctx, event); err != nil {
			return err
		}
	}
	return nil
}
