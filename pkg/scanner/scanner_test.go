package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/aegis/aegis/pkg/uem"
)

type fakeProvider struct {
	systemErr    error
	processes    []ProcessRecord
	accounts     []LocalAccount
	networkErr   error
	securityInfo SecurityInfo
}

func (f *fakeProvider) SystemInfo(context.Context) (SystemInfo, error) {
	return SystemInfo{}, f.systemErr
}
func (f *fakeProvider) LocalAccounts(context.Context) ([]LocalAccount, error) {
	return f.accounts, nil
}
func (f *fakeProvider) Processes(context.Context) ([]ProcessRecord, error) {
	return f.processes, nil
}
func (f *fakeProvider) ServicesAndStartup(context.Context) ([]Service, []StartupEntry, []ScheduledTask, error) {
	return nil, nil, nil, nil
}
func (f *fakeProvider) Network(context.Context) (NetworkInfo, error) {
	return NetworkInfo{}, f.networkErr
}
func (f *fakeProvider) Security(context.Context) (SecurityInfo, error) {
	return f.securityInfo, nil
}

func testHost() uem.Host {
	return uem.Host{
		Hostname:     "test-host",
		IPAddress:    "127.0.0.1",
		OSType:       uem.OSWindows,
		OSVersion:    "10",
		Architecture: uem.ArchitectureX64,
	}
}

func decodePayload(t *testing.T, event uem.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode UEM payload: %v", err)
	}
	return payload
}

func TestProcessScannerRedactsCommandLineAndNormalizes(t *testing.T) {
	provider := &fakeProvider{processes: []ProcessRecord{{
		PID:         42,
		PPID:        1,
		Name:        "tool.exe",
		Path:        `C:\Tools\tool.exe`,
		CommandLine: `tool.exe --password=hunter2 --mode=safe`,
		SHA256:      "abc123",
	}}}
	scanner := NewProcessScanner(provider)
	runner := NewRunner("agent-1", "tenant-1", testHost(), scanner)
	events, failures := runner.Run(context.Background())
	if len(failures) != 0 {
		t.Fatalf("unexpected failures: %v", failures)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	payload := decodePayload(t, events[0])
	processes := payload["processes"].([]any)
	process := processes[0].(map[string]any)
	if got := process["command_line"].(string); got != `tool.exe --password=[REDACTED] --mode=safe` {
		t.Fatalf("command_line = %q", got)
	}
	if payload["status"] != "OK" {
		t.Fatalf("status = %v, want OK", payload["status"])
	}
	if events[0].EventCategory != uem.BaselineInventory {
		t.Fatalf("event category = %v", events[0].EventCategory)
	}
}

func TestPermissionDeniedPayload(t *testing.T) {
	provider := &fakeProvider{
		systemErr: &PermissionError{
			Operation: "SecureBoot query",
			Err:       errors.New("access denied"),
		},
	}
	scanner := NewSystemInfoScanner(provider)
	runner := NewRunner("agent-1", "tenant-1", testHost(), scanner)
	events, failures := runner.Run(context.Background())
	if len(failures) != 0 {
		t.Fatalf("unexpected failures: %v", failures)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	payload := decodePayload(t, events[0])
	if payload["status"] != "PERMISSION_DENIED" {
		t.Fatalf("status = %v, want PERMISSION_DENIED", payload["status"])
	}
	if payload["reason_code"] != "PERMISSION_DENIED" {
		t.Fatalf("reason_code = %v", payload["reason_code"])
	}
}

func TestUnavailablePayload(t *testing.T) {
	scanner := NewNetworkScanner(&fakeProvider{networkErr: errors.New("provider unavailable")})
	runner := NewRunner("agent-1", "tenant-1", testHost(), scanner)
	events, failures := runner.Run(context.Background())
	if len(failures) != 0 {
		t.Fatalf("unexpected failures: %v", failures)
	}
	payload := decodePayload(t, events[0])
	if payload["status"] != "UNAVAILABLE" {
		t.Fatalf("status = %v, want UNAVAILABLE", payload["status"])
	}
}

func TestSecurityScannerReportsDefenderPermissionDenied(t *testing.T) {
	provider := &fakeProvider{securityInfo: SecurityInfo{
		Defender: DefenderStatus{
			Status:     "PERMISSION_DENIED",
			ReasonCode: "PERMISSION_DENIED",
		},
	}}
	scanner := NewSecurityConfigScanner(provider)
	runner := NewRunner("agent-1", "tenant-1", testHost(), scanner)
	events, failures := runner.Run(context.Background())
	if len(failures) != 0 {
		t.Fatalf("unexpected failures: %v", failures)
	}
	payload := decodePayload(t, events[0])
	if payload["status"] != "PERMISSION_DENIED" {
		t.Fatalf("status = %v, want PERMISSION_DENIED", payload["status"])
	}
	defender := payload["defender"].(map[string]any)
	if defender["status"] != "PERMISSION_DENIED" {
		t.Fatalf("defender status = %v", defender["status"])
	}
}
