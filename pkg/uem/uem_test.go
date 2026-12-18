package uem

import (
	"encoding/json"
	"testing"
)

func testHost() Host {
	return Host{
		Hostname:     "workstation-01",
		IPAddress:    "192.168.1.45",
		OSType:       OSWindows,
		OSVersion:    "10.0.19045",
		Architecture: ArchitectureX64,
	}
}

func TestNewEventProducesValidEnvelope(t *testing.T) {
	event, err := NewEvent("agt-001", "tenant-001", "PROCESS_START", ContinuousTelemetry, testHost(), map[string]any{"process": map[string]any{"pid": 4012}})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	if event.Schema != SchemaURL {
		t.Fatalf("Schema = %q, want %q", event.Schema, SchemaURL)
	}
	if event.SeverityScore != 0 {
		t.Fatalf("SeverityScore = %d, want 0", event.SeverityScore)
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded.Validate() error = %v", err)
	}
}

func TestEventValidateRejectsInvalidFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Event)
	}{
		{"bad severity low", func(e *Event) { e.SeverityScore = -1 }},
		{"bad severity high", func(e *Event) { e.SeverityScore = 101 }},
		{"missing agent", func(e *Event) { e.AgentID = "" }},
		{"missing tenant", func(e *Event) { e.TenantID = "" }},
		{"bad OS", func(e *Event) { e.Host.OSType = "plan9" }},
		{"bad payload", func(e *Event) { e.Payload = json.RawMessage(`{`) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := NewEvent("agt-001", "tenant-001", "SYSTEM_POSTURE", BaselineInventory, testHost(), map[string]bool{"secure_boot_enabled": true})
			if err != nil {
				t.Fatalf("NewEvent() error = %v", err)
			}
			tt.mutate(&event)
			if err := event.Validate(); err == nil {
				t.Fatal("Validate() returned nil, want validation error")
			}
		})
	}
}
