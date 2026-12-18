package scanner

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type Status string

const (
	StatusOK               Status = "OK"
	StatusPartial          Status = "PARTIAL"
	StatusPermissionDenied Status = "PERMISSION_DENIED"
	StatusUnavailable      Status = "UNAVAILABLE"
)

type PermissionError struct {
	Operation string
	Err       error
}

func (e *PermissionError) Error() string {
	return fmt.Sprintf("permission denied for %s: %v", e.Operation, e.Err)
}

func (e *PermissionError) Unwrap() error {
	return e.Err
}

type Scanner interface {
	Name() string
	EventType() string
	Scan(context.Context, uem.Host) (uem.Event, error)
}

type Runner struct {
	agentID  string
	tenantID string
	host     uem.Host
	scanners []Scanner
}

func NewRunner(agentID, tenantID string, host uem.Host, scanners ...Scanner) *Runner {
	return &Runner{
		agentID:  agentID,
		tenantID: tenantID,
		host:     host,
		scanners: scanners,
	}
}

func (r *Runner) Run(ctx context.Context) ([]uem.Event, []error) {
	events := make([]uem.Event, 0, len(r.scanners))
	failures := make([]error, 0)
	for _, scan := range r.scanners {
		if providerScanner, ok := scan.(*ProviderScanner); ok {
			providerScanner.agentID = r.agentID
			providerScanner.tenantID = r.tenantID
		}
		event, err := scan.Scan(ctx, r.host)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", scan.Name(), err))
			continue
		}
		if err := event.Validate(); err != nil {
			failures = append(failures, fmt.Errorf("%s: invalid UEM event: %w", scan.Name(), err))
			continue
		}
		events = append(events, event)
	}
	return events, failures
}

type BasePayload struct {
	Status      Status    `json:"status"`
	Scanner     string    `json:"scanner"`
	CollectedAt time.Time `json:"collected_at"`
	Reason      string    `json:"reason,omitempty"`
	ReasonCode  string    `json:"reason_code,omitempty"`
}

func PayloadPayload(scannerName string, status Status, payload any, reasonCode, reason string) (map[string]any, error) {
	base := map[string]any{
		"status":       status,
		"scanner":      scannerName,
		"collected_at": time.Now().UTC(),
	}
	if reasonCode != "" {
		base["reason_code"] = reasonCode
	}
	if reason != "" {
		base["reason"] = reason
	}

	details, ok := payload.(map[string]any)
	if ok {
		for key, value := range details {
			base[key] = value
		}
		return base, nil
	}
	return nil, errors.New("scanner payload must be a map")
}
