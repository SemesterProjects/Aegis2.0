package engine

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/aegis/aegis/pkg/uem"
)

type mockSlowTransport struct {
	events []uem.Event
}

func (m *mockSlowTransport) Send(_ context.Context, events []uem.Event) error {
	m.events = append(m.events, events...)
	return nil
}

func testEvent(t *testing.T, payload any) uem.Event {
	t.Helper()
	event, err := uem.NewEvent("agent-1", "tenant-1", "PROCESS_START", uem.ContinuousTelemetry, uem.Host{
		Hostname:     "host",
		OSType:       uem.OSWindows,
		OSVersion:    "11",
		Architecture: uem.ArchitectureX64,
	}, payload)
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	return event
}

func TestFastPathKnownHashIsUnderOneMillisecond(t *testing.T) {
	store := NewRuleStore(Rule{Type: RuleKnownHash, Hash: "bad123"})
	fast := NewFastPath(store)
	event := testEvent(t, map[string]any{"sha256": "BAD123", "name": "malware.exe"})

	start := time.Now()
	alerts := fast.Evaluate(event)
	elapsed := time.Since(start)
	if elapsed >= time.Millisecond {
		t.Fatalf("Fast Path evaluation took %v, want <1ms", elapsed)
	}
	if len(alerts) != 1 || alerts[0].Action != "INTERCEPT_ALERT" {
		t.Fatalf("alerts = %#v", alerts)
	}
}

func TestFastPathLineageAndCanary(t *testing.T) {
	store := NewRuleStore(
		Rule{Type: RuleSuspiciousLineage, ParentName: "winword.exe", ChildName: "powershell.exe"},
		Rule{Type: RuleCanaryModify, CanaryPath: `C:\Windows\Canary\aegis.decoy`},
	)
	fast := NewFastPath(store)

	lineage := testEvent(t, map[string]any{
		"name":           "powershell.exe",
		"parent_process": map[string]any{"name": "winword.exe"},
	})
	if alerts := fast.Evaluate(lineage); len(alerts) != 1 {
		t.Fatalf("lineage alerts = %#v", alerts)
	}
	raw := map[string]any{"path": `C:\Windows\Canary\aegis.decoy`, "is_canary": true}
	canary := testEvent(t, raw)
	if alerts := fast.Evaluate(canary); len(alerts) != 1 {
		t.Fatalf("canary alerts = %#v", alerts)
	}

	unrelated := testEvent(t, map[string]any{
		"name":         "powershell.exe",
		"command_line": "winword.exe /safe",
	})
	if alerts := fast.Evaluate(unrelated); len(alerts) != 0 {
		t.Fatalf("unrelated lineage alerts = %#v, want none", alerts)
	}
}

func TestSlowPathBatchesAsynchronously(t *testing.T) {
	transport := &mockSlowTransport{}
	slow := NewSlowPath(transport, 100, 10, 5*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer slow.Stop()

	engine := NewDualPathEngine(NewFastPath(NewRuleStore()), slow)
	engine.Start(ctx)
	event := testEvent(t, map[string]any{"pid": 10})
	alerts, queued := engine.Process(event)
	if len(alerts) != 0 || !queued {
		t.Fatalf("alerts=%v queued=%v", alerts, queued)
	}
	time.Sleep(20 * time.Millisecond)
	if len(transport.events) != 1 {
		t.Fatalf("transport events = %d, want 1", len(transport.events))
	}
}

func TestUEMPayloadSerialization(t *testing.T) {
	event := testEvent(t, map[string]json.RawMessage{"process": json.RawMessage(`{"pid":10}`)})
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("empty encoded event")
	}
}
