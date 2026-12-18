package scanner

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/aegis/aegis/pkg/agent"
	"github.com/aegis/aegis/pkg/uem"
)

type ProviderScanner struct {
	name      string
	eventType string
	provider  Provider
	collect   func(context.Context) (map[string]any, error)
	agentID   string
	tenantID  string
}

func (s *ProviderScanner) Name() string      { return s.name }
func (s *ProviderScanner) EventType() string { return s.eventType }

func (s *ProviderScanner) Scan(ctx context.Context, host uem.Host) (uem.Event, error) {
	details, err := s.collect(ctx)
	status := StatusOK
	reasonCode := ""
	reason := ""
	if err != nil {
		var permission *PermissionError
		if errors.As(err, &permission) {
			status = StatusPermissionDenied
			reasonCode = "PERMISSION_DENIED"
		} else {
			status = StatusUnavailable
			reasonCode = "COLLECTION_UNAVAILABLE"
		}
		reason = err.Error()
		details = map[string]any{}
	}
	payload, err := PayloadPayload(s.name, status, details, reasonCode, reason)
	if err != nil {
		return uem.Event{}, err
	}
	return uem.NewEvent(s.agentID, s.tenantID, s.eventType, uem.BaselineInventory, host, payload)
}

func NewSystemInfoScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "SystemInfoScanner", eventType: "SYSTEM_POSTURE", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		info, err := provider.SystemInfo(ctx)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(info)
		var details map[string]any
		_ = json.Unmarshal(raw, &details)
		if info.SecureBootEnabled == nil {
			details["status"] = StatusPartial
			details["reason_code"] = "PARTIAL_COLLECTION"
			details["reason"] = "SecureBoot status unavailable"
		}
		return details, nil
	}
	return s
}

func NewUserAccountScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "UserAccountScanner", eventType: "USER_ACCOUNT_INVENTORY", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		accounts, err := provider.LocalAccounts(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"accounts": accounts}, nil
	}
	return s
}

func NewProcessScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "ProcessScanner", eventType: "PROCESS_INVENTORY", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		processes, err := provider.Processes(ctx)
		if err != nil {
			return nil, err
		}
		for i := range processes {
			processes[i].CommandLine = agent.RedactSensitiveArguments(processes[i].CommandLine)
		}
		return map[string]any{"processes": processes}, nil
	}
	return s
}

func NewServicesAndStartupScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "ServicesAndStartupScanner", eventType: "STARTUP_INVENTORY", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		services, startup, tasks, err := provider.ServicesAndStartup(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"services":        services,
			"startup_entries": startup,
			"scheduled_tasks": tasks,
		}, nil
	}
	return s
}

func NewNetworkScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "NetworkScanner", eventType: "NETWORK_POSTURE", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		info, err := provider.Network(ctx)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(info)
		var details map[string]any
		_ = json.Unmarshal(raw, &details)
		return details, nil
	}
	return s
}

func NewSecurityConfigScanner(provider Provider) Scanner {
	s := &ProviderScanner{name: "SecurityConfigScanner", eventType: "SECURITY_POSTURE", provider: provider}
	s.collect = func(ctx context.Context) (map[string]any, error) {
		info, err := provider.Security(ctx)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(info)
		var details map[string]any
		_ = json.Unmarshal(raw, &details)
		if info.Defender.Status == "PERMISSION_DENIED" {
			details["status"] = StatusPermissionDenied
			details["reason_code"] = "PERMISSION_DENIED"
			details["reason"] = "Defender status requires elevated privileges"
		} else if info.Defender.Status == "UNAVAILABLE" {
			details["status"] = StatusPartial
			details["reason_code"] = "PARTIAL_COLLECTION"
			details["reason"] = "Defender status unavailable"
		}
		return details, nil
	}
	return s
}
