package windows

import (
	"context"
	"testing"

	"github.com/aegis/aegis/pkg/collector"
)

func TestMockProviderStreams(t *testing.T) {
	ctx := context.Background()
	provider := NewMockProvider(4)

	processes, err := provider.ProcessEvents(ctx)
	if err != nil {
		t.Fatalf("ProcessEvents() error = %v", err)
	}
	provider.Processes <- collector.ProcessEvent{PID: 10, PPID: 1, Action: "START"}
	process := <-processes
	if process.PID != 10 {
		t.Fatalf("PID = %d, want 10", process.PID)
	}

	files, err := provider.FileEvents(ctx)
	if err != nil {
		t.Fatalf("FileEvents() error = %v", err)
	}
	provider.Files <- collector.FileEvent{Action: "MODIFY", Path: `C:\Windows\Temp\a`, EntropyScore: 7.9}
	file := <-files
	if file.Action != "MODIFY" {
		t.Fatalf("file action = %q", file.Action)
	}
}
