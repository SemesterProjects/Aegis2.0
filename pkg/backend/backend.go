package backend

import (
	"context"

	"github.com/aegis/aegis/pkg/uem"
)

type KafkaProducer interface {
	Produce(context.Context, []uem.Event) error
}

type ClickHouseStore interface {
	Insert(context.Context, uem.Event) error
	QueryByEventType(context.Context, string) ([]uem.Event, error)
}
