package collector

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/aegis/aegis/pkg/agent"
	"github.com/aegis/aegis/pkg/engine"
	"github.com/aegis/aegis/pkg/uem"
)

type RingBuffer interface {
	Append(context.Context, uem.Event) error
}

type FastPathEvaluator interface {
	Evaluate(uem.Event) []engine.Alert
}

type PipelineResult struct {
	Event             uem.Event
	Alerts            []engine.Alert
	FastPathEvaluated bool
	Persisted         bool
	Filtered          bool
}

type Pipeline struct {
	Normalizer       EventNormalizer
	Buffer           RingBuffer
	FastPath         FastPathEvaluator
	AllowedFileRoots []string
	CanaryPaths      []string
	// OnResult runs on the collector callback goroutine and must not block.
	OnResult func(PipelineResult, error)
}

func NewPipeline(normalizer EventNormalizer, buffer RingBuffer) *Pipeline {
	return &Pipeline{
		Normalizer: normalizer,
		Buffer:     buffer,
		AllowedFileRoots: []string{
			`C:\Windows`,
			`C:\ProgramData`,
			`C:\Program Files`,
			`C:\Program Files (x86)`,
			"/etc",
			"/var",
			"/usr",
			"/opt",
		},
	}
}

func (p *Pipeline) Process(event RawEvent) {
	result, err := p.ProcessWithResult(context.Background(), event)
	if p.OnResult != nil {
		p.OnResult(result, err)
	} else {
		for _, alert := range result.Alerts {
			log.Printf(
				"FastPath alert: rule=%s event=%s action=%s reason=%s",
				alert.RuleType,
				alert.EventID,
				alert.Action,
				alert.Reason,
			)
		}
	}
	if err != nil {
		log.Printf("collector pipeline failed for %s: %v", result.Event.EventID, err)
	}
}

func (p *Pipeline) ProcessContext(ctx context.Context, event RawEvent) error {
	_, err := p.ProcessWithResult(ctx, event)
	return err
}

func (p *Pipeline) ProcessWithResult(ctx context.Context, event RawEvent) (PipelineResult, error) {
	var result PipelineResult
	event.Timestamp = time.Now().UTC()

	switch payload := event.Payload.(type) {
	case ProcessEvent:
		payload.CommandLine = agent.RedactSensitiveArguments(payload.CommandLine)
		event.Payload = payload
	case *ProcessEvent:
		payload.CommandLine = agent.RedactSensitiveArguments(payload.CommandLine)
	case FileEvent:
		payload.Path = filepath.Clean(payload.Path)
		payload.IsCanary = p.isCanary(payload.Path)
		if !p.pathAllowed(payload.Path) {
			result.Filtered = true
			return result, nil
		}
		payload.SHA256 = ""
		event.Payload = payload
	case *FileEvent:
		payload.Path = filepath.Clean(payload.Path)
		payload.IsCanary = p.isCanary(payload.Path)
		if !p.pathAllowed(payload.Path) {
			result.Filtered = true
			return result, nil
		}
		payload.SHA256 = ""
	case NetworkEvent:
		payload.DNSQuery = sanitizeDNS(payload.DNSQuery)
		event.Payload = payload
	case *NetworkEvent:
		payload.DNSQuery = sanitizeDNS(payload.DNSQuery)
	case RegistryEvent:
		payload.ValueName = strings.TrimSpace(payload.ValueName)
		event.Payload = payload
	case *RegistryEvent:
		payload.ValueName = strings.TrimSpace(payload.ValueName)
	}

	normalized, err := p.Normalizer.Normalize(event)
	if err != nil {
		return result, err
	}
	result.Event = normalized
	if p.FastPath != nil {
		result.FastPathEvaluated = true
		result.Alerts = p.FastPath.Evaluate(normalized)
	}
	if p.Buffer == nil {
		return result, errors.New("local event buffer is not configured")
	}
	if err := p.Buffer.Append(ctx, normalized); err != nil {
		return result, err
	}
	result.Persisted = true
	return result, nil
}

func (p *Pipeline) isCanary(path string) bool {
	clean := strings.ToLower(filepath.Clean(path))
	for _, canary := range p.CanaryPaths {
		if strings.EqualFold(filepath.Clean(canary), clean) {
			return true
		}
	}
	return false
}

func (p *Pipeline) pathAllowed(path string) bool {
	clean := filepath.Clean(path)
	for _, root := range p.AllowedFileRoots {
		rootClean := filepath.Clean(root)
		if clean == rootClean || strings.HasPrefix(strings.ToLower(clean)+string(filepath.Separator), strings.ToLower(rootClean)+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func sanitizeDNS(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 253 {
		return value[:253]
	}
	return value
}
