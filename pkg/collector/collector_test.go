package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/aegis/aegis/pkg/engine"
	"github.com/aegis/aegis/pkg/storage"
	"github.com/aegis/aegis/pkg/uem"
)

type memoryRing struct {
	events []uem.Event
}

func (m *memoryRing) Append(_ context.Context, event uem.Event) error {
	m.events = append(m.events, event)
	return nil
}

func testHost() uem.Host {
	return uem.Host{
		Hostname:     "collector-host",
		IPAddress:    "127.0.0.1",
		OSType:       uem.OSWindows,
		OSVersion:    "11",
		Architecture: uem.ArchitectureX64,
	}
}

func TestShannonEntropy(t *testing.T) {
	random := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	repeated := []byte("aaaaaaaaaaaaaaaa")
	if got := ShannonEntropy(repeated); got >= ShannonEntropy(random) {
		t.Fatalf("repeated entropy %f is not lower than random entropy %f", got, ShannonEntropy(random))
	}
}

func TestProcessPipelineRedactsAndEnqueues(t *testing.T) {
	ring := &memoryRing{}
	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, ring)

	err := pipeline.ProcessContext(context.Background(), RawEvent{
		Type:      "PROCESS_START",
		Timestamp: time.Now().UTC(),
		Severity:  SeverityLow,
		Payload: ProcessEvent{
			Action:      "START",
			PID:         42,
			PPID:        1,
			CommandLine: `powershell.exe --password=hunter2 -Token secret`,
		},
	})
	if err != nil {
		t.Fatalf("ProcessContext() error = %v", err)
	}
	if len(ring.events) != 1 {
		t.Fatalf("queued events = %d, want 1", len(ring.events))
	}
	var payload map[string]any
	if err := json.Unmarshal(ring.events[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	data := payload["data"].(map[string]any)
	commandLine := data["command_line"].(string)
	if commandLine != `powershell.exe --password=[REDACTED] -Token [REDACTED]` {
		t.Fatalf("command_line = %q", commandLine)
	}
}

func TestFilePipelineRejectsOutOfScopeAndPersistsHighSeverity(t *testing.T) {
	ring := &memoryRing{}
	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, ring)

	err := pipeline.ProcessContext(context.Background(), RawEvent{
		Type:     "FILE_MODIFY",
		Severity: SeverityBenign,
		Payload:  FileEvent{Path: `C:\Users\alice\Documents\private.docx`, EntropyScore: 1.0},
	})
	if err != nil {
		t.Fatalf("ProcessContext() personal path error = %v", err)
	}
	if len(ring.events) != 0 {
		t.Fatalf("out-of-scope event was queued")
	}

	err = pipeline.ProcessContext(context.Background(), RawEvent{
		Type:     "FILE_MODIFY",
		Severity: SeverityCritical,
		Payload:  FileEvent{Path: `C:\Windows\Temp\encrypted.bin`, EntropyScore: 7.98, IsCanary: true},
	})
	if err != nil {
		t.Fatalf("ProcessContext() attack error = %v", err)
	}
	if len(ring.events) != 1 {
		t.Fatalf("high-severity event count = %d, want 1", len(ring.events))
	}
}

func TestProcessEventRunsFastPathAndPersistsRedactedEvidence(t *testing.T) {
	ring, err := storage.OpenRingBuffer(filepath.Join(t.TempDir(), "events.sqlite"), 16)
	if err != nil {
		t.Fatalf("OpenRingBuffer() error = %v", err)
	}
	defer ring.Close()

	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, ring)
	pipeline.FastPath = engine.NewFastPath(engine.NewRuleStore(engine.Rule{
		Type:       engine.RuleSuspiciousLineage,
		ParentName: "winword.exe",
		ChildName:  "powershell.exe",
	}))

	processes := make(chan ProcessEvent, 1)
	results := make(chan PipelineResult, 1)
	resultErrors := make(chan error, 1)
	pipeline.OnResult = func(result PipelineResult, err error) {
		results <- result
		resultErrors <- err
	}
	runtime := NewRuntime(pipeline, &ProcessCollector{Events: processes})
	if err := runtime.Start(context.Background()); err != nil {
		t.Fatalf("Runtime.Start() error = %v", err)
	}
	processes <- ProcessEvent{
		Action:             "START",
		PID:                4012,
		PPID:               1024,
		Name:               "powershell.exe",
		CommandLine:        `powershell.exe --password=hunter2`,
		InjectionIndicator: true,
		ParentProcess: &ProcessIdentity{
			PID:  1024,
			Name: "winword.exe",
		},
	}
	close(processes)
	result := <-results
	if err := <-resultErrors; err != nil {
		t.Fatalf("runtime pipeline error = %v", err)
	}
	if err := runtime.Stop(context.Background()); err != nil {
		t.Fatalf("Runtime.Stop() error = %v", err)
	}
	if !result.FastPathEvaluated || !result.Persisted {
		t.Fatalf("result = %#v, want Fast Path evaluated and event persisted", result)
	}
	if len(result.Alerts) != 1 || result.Alerts[0].EventID != result.Event.EventID {
		t.Fatalf("alerts = %#v, want alert for event %s", result.Alerts, result.Event.EventID)
	}

	pending, err := ring.Pending(context.Background(), 16)
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pending) != 1 || pending[0].EventID != result.Event.EventID {
		t.Fatalf("pending events = %#v, want persisted event %s", pending, result.Event.EventID)
	}
	var envelope map[string]any
	if err := json.Unmarshal(pending[0].Payload, &envelope); err != nil {
		t.Fatalf("decode UEM payload: %v", err)
	}
	data := envelope["data"].(map[string]any)
	if got := data["command_line"]; got != `powershell.exe --password=[REDACTED]` {
		t.Fatalf("persisted command_line = %v, want redacted value", got)
	}
}

type failingRing struct {
	err error
}

func (r failingRing) Append(context.Context, uem.Event) error {
	return r.err
}

func TestPipelineReturnsAlertAndPersistenceFailure(t *testing.T) {
	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, failingRing{err: errors.New("disk unavailable")})
	pipeline.FastPath = engine.NewFastPath(engine.NewRuleStore(engine.Rule{
		Type:       engine.RuleSuspiciousLineage,
		ParentName: "winword.exe",
		ChildName:  "powershell.exe",
	}))

	result, err := pipeline.ProcessWithResult(context.Background(), RawEvent{
		Type:     "PROCESS_START",
		Severity: SeverityHigh,
		Payload: ProcessEvent{
			Name: "powershell.exe",
			ParentProcess: &ProcessIdentity{
				Name: "winword.exe",
			},
		},
	})
	if err == nil {
		t.Fatal("ProcessWithResult() error = nil, want persistence failure")
	}
	if result.Persisted || len(result.Alerts) != 1 {
		t.Fatalf("result = %#v, want alert retained and persistence failure reported", result)
	}
}

func TestPipelineLogsAlertsWithoutResultHandler(t *testing.T) {
	var output bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previousOutput)

	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, &memoryRing{})
	pipeline.FastPath = engine.NewFastPath(engine.NewRuleStore(engine.Rule{
		Type:       engine.RuleSuspiciousLineage,
		ParentName: "winword.exe",
		ChildName:  "powershell.exe",
	}))

	pipeline.Process(RawEvent{
		Type:     "PROCESS_START",
		Severity: SeverityHigh,
		Payload: ProcessEvent{
			Name: "powershell.exe",
			ParentProcess: &ProcessIdentity{
				Name: "winword.exe",
			},
		},
	})
	if !bytes.Contains(output.Bytes(), []byte("FastPath alert: rule=SUSPICIOUS_PARENT_CHILD")) {
		t.Fatalf("log output %q does not include the FastPath alert", output.String())
	}
}

func TestCollectorThroughputAndCancellation(t *testing.T) {
	stream := make(chan ProcessEvent, 1000)
	for i := 0; i < 1000; i++ {
		stream <- ProcessEvent{Action: "START", PID: uint32(i + 1), PPID: 1}
	}
	close(stream)

	ring := &memoryRing{}
	pipeline := NewPipeline(EventNormalizer{
		AgentID:  "agent-1",
		TenantID: "tenant-1",
		Host:     testHost(),
	}, ring)
	collector := &ProcessCollector{Events: stream}
	runtime := NewRuntime(pipeline, collector)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := runtime.Start(ctx); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := runtime.Stop(context.Background()); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if len(ring.events) != 1000 {
		t.Fatalf("queued events = %d, want 1000", len(ring.events))
	}
}
