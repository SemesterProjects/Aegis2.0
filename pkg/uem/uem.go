package uem

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const SchemaURL = "https://aegis.ai/schemas/uem/v1.0.json"

type OSType string

const (
	OSWindows OSType = "windows"
	OSLinux   OSType = "linux"
	OSMacOS   OSType = "macos"
)

type Architecture string

const (
	ArchitectureX64   Architecture = "x64"
	ArchitectureARM64 Architecture = "arm64"
)

type EventCategory string

const (
	BaselineInventory   EventCategory = "BASELINE_INVENTORY"
	ContinuousTelemetry EventCategory = "CONTINUOUS_TELEMETRY"
)

type Host struct {
	Hostname     string       `json:"hostname"`
	IPAddress    string       `json:"ip_address"`
	OSType       OSType       `json:"os_type"`
	OSVersion    string       `json:"os_version"`
	Architecture Architecture `json:"architecture"`
}

type Event struct {
	Schema        string          `json:"$schema"`
	EventID       string          `json:"event_id"`
	TimestampUTC  time.Time       `json:"timestamp_utc"`
	AgentID       string          `json:"agent_id"`
	TenantID      string          `json:"tenant_id"`
	Host          Host            `json:"host"`
	EventType     string          `json:"event_type"`
	EventCategory EventCategory   `json:"event_category"`
	SeverityScore int             `json:"severity_score"`
	Payload       json.RawMessage `json:"payload"`
}

func NewEvent(agentID, tenantID, eventType string, category EventCategory, host Host, payload any) (Event, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return Event{}, fmt.Errorf("marshal UEM payload: %w", err)
	}

	event := Event{
		Schema:        SchemaURL,
		EventID:       uuid.NewString(),
		TimestampUTC:  time.Now().UTC(),
		AgentID:       agentID,
		TenantID:      tenantID,
		Host:          host,
		EventType:     eventType,
		EventCategory: category,
		Payload:       rawPayload,
	}
	if err := event.Validate(); err != nil {
		return Event{}, err
	}
	return event, nil
}

func (e Event) Validate() error {
	var problems []error
	if e.Schema != SchemaURL {
		problems = append(problems, errors.New("invalid $schema"))
	}
	if _, err := uuid.Parse(e.EventID); err != nil {
		problems = append(problems, errors.New("invalid event_id"))
	}
	if e.TimestampUTC.IsZero() {
		problems = append(problems, errors.New("timestamp_utc is required"))
	}
	if e.AgentID == "" {
		problems = append(problems, errors.New("agent_id is required"))
	}
	if e.TenantID == "" {
		problems = append(problems, errors.New("tenant_id is required"))
	}
	if e.Host.Hostname == "" {
		problems = append(problems, errors.New("host.hostname is required"))
	}
	if e.Host.OSType != OSWindows && e.Host.OSType != OSLinux && e.Host.OSType != OSMacOS {
		problems = append(problems, errors.New("invalid host.os_type"))
	}
	if e.Host.Architecture != ArchitectureX64 && e.Host.Architecture != ArchitectureARM64 {
		problems = append(problems, errors.New("invalid host.architecture"))
	}
	if e.EventType == "" {
		problems = append(problems, errors.New("event_type is required"))
	}
	if e.EventCategory != BaselineInventory && e.EventCategory != ContinuousTelemetry {
		problems = append(problems, errors.New("invalid event_category"))
	}
	if e.SeverityScore < 0 || e.SeverityScore > 100 {
		problems = append(problems, errors.New("severity_score must be between 0 and 100"))
	}
	if len(e.Payload) == 0 {
		problems = append(problems, errors.New("payload is required"))
	} else if !json.Valid(e.Payload) {
		problems = append(problems, errors.New("payload must be valid JSON"))
	}
	if len(problems) > 0 {
		return errors.Join(problems...)
	}
	return nil
}
