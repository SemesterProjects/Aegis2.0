package collector

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/aegis/aegis/pkg/agent"
	"github.com/aegis/aegis/pkg/uem"
)

type RingBuffer interface {
	Append(context.Context, uem.Event) error
}

type Pipeline struct {
	Normalizer       EventNormalizer
	Buffer           RingBuffer
	AllowedFileRoots []string
	CanaryPaths      []string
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
	_ = p.ProcessContext(context.Background(), event)
}

func (p *Pipeline) ProcessContext(ctx context.Context, event RawEvent) error {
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
			return nil
		}
		payload.SHA256 = ""
		event.Payload = payload
	case *FileEvent:
		payload.Path = filepath.Clean(payload.Path)
		payload.IsCanary = p.isCanary(payload.Path)
		if !p.pathAllowed(payload.Path) {
			return nil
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
		return err
	}
	if int(event.Severity) >= 50 {
		return nil
	}
	if p.Buffer == nil {
		return nil
	}
	return p.Buffer.Append(ctx, normalized)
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
