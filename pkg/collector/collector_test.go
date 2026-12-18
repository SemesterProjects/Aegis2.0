package collector

import (
	"context"
	"encoding/json"
	"testing"
	"time"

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

func TestFilePipelineRejectsOutOfScopeAndAttackIsNotEnqueued(t *testing.T) {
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
	if len(ring.events) != 0 {
		t.Fatalf("simulated attack event was enqueued as low-risk")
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
