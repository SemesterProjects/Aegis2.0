package engine

import (
	"encoding/json"
	"strings"

	"github.com/aegis/aegis/pkg/uem"
)

type FastPath struct {
	rules *RuleStore
}

func NewFastPath(rules *RuleStore) *FastPath {
	return &FastPath{rules: rules}
}

func (f *FastPath) Evaluate(event uem.Event) []Alert {
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		return nil
	}

	var alerts []Alert
	for _, rule := range f.rules.Rules() {
		switch rule.Type {
		case RuleKnownHash:
			if containsHash(payload, rule.Hash) {
				alerts = append(alerts, Alert{
					RuleType: rule.Type,
					EventID:  event.EventID,
					Action:   "INTERCEPT_ALERT",
					Reason:   "known bad file hash",
				})
			}
		case RuleSuspiciousLineage:
			if hasSuspiciousLineage(payload, rule.ParentName, rule.ChildName) {
				alerts = append(alerts, Alert{
					RuleType: rule.Type,
					EventID:  event.EventID,
					Action:   "INTERCEPT_ALERT",
					Reason:   "suspicious parent-child execution lineage",
				})
			}
		case RuleCanaryModify:
			if isCanaryModification(payload, rule.CanaryPath) {
				alerts = append(alerts, Alert{
					RuleType: rule.Type,
					EventID:  event.EventID,
					Action:   "INTERCEPT_ALERT",
					Reason:   "decoy canary modification",
				})
			}
		}
	}
	return alerts
}

func containsHash(payload map[string]any, hash string) bool {
	text := strings.ToLower(string(mustJSON(payload)))
	return strings.Contains(text, strings.ToLower(hash))
}

func mustJSON(value any) []byte {
	data, _ := json.Marshal(value)
	return data
}

func hasSuspiciousLineage(payload map[string]any, parentName, childName string) bool {
	data, ok := payload["data"].(map[string]any)
	if ok {
		payload = data
	}

	process := payload
	if nested, ok := payload["process"].(map[string]any); ok {
		process = nested
	}
	child := stringField(process, "name")

	parent := ""
	if nested, ok := payload["parent_process"].(map[string]any); ok {
		parent = stringField(nested, "name")
	}
	if parent == "" {
		if nested, ok := process["parent_process"].(map[string]any); ok {
			parent = stringField(nested, "name")
		}
	}
	if parent == "" {
		parent = stringField(payload, "parent_name")
	}

	return parent != "" && child != "" &&
		strings.EqualFold(strings.TrimSpace(parent), strings.TrimSpace(parentName)) &&
		strings.EqualFold(strings.TrimSpace(child), strings.TrimSpace(childName))
}

func stringField(payload map[string]any, key string) string {
	value, _ := payload[key].(string)
	return value
}

func isCanaryModification(payload map[string]any, canaryPath string) bool {
	if path, ok := payload["path"].(string); ok {
		if strings.EqualFold(path, canaryPath) {
			if enabled, ok := payload["is_canary"].(bool); ok && enabled {
				return true
			}
		}
	}
	text := strings.ToLower(string(mustJSON(payload)))
	if !strings.Contains(text, strings.ToLower(canaryPath)) {
		return false
	}
	for key, value := range payload {
		if strings.EqualFold(key, "is_canary") {
			if enabled, ok := value.(bool); ok && enabled {
				return true
			}
		}
	}
	return strings.Contains(text, `"is_canary":true`)
}
