package collector

import (
	"context"
	"encoding/json"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type Severity int

const (
	SeverityBenign   Severity = 0
	SeverityLow      Severity = 25
	SeverityMedium   Severity = 50
	SeverityHigh     Severity = 75
	SeverityCritical Severity = 100
)

type RawEvent struct {
	Type      string
	Timestamp time.Time
	Severity  Severity
	Payload   any
}

type ProcessEvent struct {
	Action             string           `json:"action"`
	PID                uint32           `json:"pid"`
	PPID               uint32           `json:"ppid"`
	Name               string           `json:"name"`
	Path               string           `json:"path"`
	CommandLine        string           `json:"command_line"`
	User               string           `json:"user"`
	SHA256             string           `json:"sha256"`
	ParentProcess      *ProcessIdentity `json:"parent_process,omitempty"`
	InjectionIndicator bool             `json:"injection_indicator"`
}

type ProcessIdentity struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
}

type FileEvent struct {
	Action              string  `json:"action"`
	Path                string  `json:"path"`
	SizeBytes           uint64  `json:"size_bytes"`
	EntropyScore        float64 `json:"entropy_score"`
	IsCanary            bool    `json:"is_canary"`
	WriteVelocity       float64 `json:"write_velocity_events_per_sec"`
	InitiatingProcessID uint32  `json:"initiating_process_id"`
	SHA256              string  `json:"sha256,omitempty"`
}

type NetworkEvent struct {
	Protocol   string `json:"protocol"`
	Direction  string `json:"direction"`
	State      string `json:"state"`
	LocalIP    string `json:"local_ip"`
	LocalPort  uint16 `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint16 `json:"remote_port"`
	DNSQuery   string `json:"dns_query,omitempty"`
	ProcessID  uint32 `json:"process_id"`
}

type RegistryEvent struct {
	Action      string `json:"action"`
	KeyPath     string `json:"key_path"`
	ValueName   string `json:"value_name"`
	DataType    string `json:"data_type"`
	ProcessID   uint32 `json:"process_id"`
	Persistence bool   `json:"persistence"`
}

type AuthEvent struct {
	Action            string `json:"action"`
	Username          string `json:"username"`
	Domain            string `json:"domain"`
	LogonID           string `json:"logon_id"`
	SourceIP          string `json:"source_ip,omitempty"`
	ProcessID         uint32 `json:"process_id,omitempty"`
	PrivilegeChange   bool   `json:"privilege_change"`
	TokenManipulation bool   `json:"token_manipulation"`
}

type Collector interface {
	Name() string
	Start(context.Context, func(RawEvent)) error
	Stop(context.Context) error
}

type EventNormalizer struct {
	AgentID  string
	TenantID string
	Host     uem.Host
}

func (n EventNormalizer) Normalize(event RawEvent) (uem.Event, error) {
	payload := map[string]any{
		"timestamp": event.Timestamp.UTC(),
		"severity":  int(event.Severity),
		"data":      event.Payload,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return uem.Event{}, err
	}
	result, err := uem.NewEvent(n.AgentID, n.TenantID, event.Type, uem.ContinuousTelemetry, n.Host, json.RawMessage(raw))
	if err == nil {
		result.SeverityScore = int(event.Severity)
	}
	return result, err
}
