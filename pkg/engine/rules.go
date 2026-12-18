package engine

import (
	"sync"
)

type RuleType string

const (
	RuleKnownHash         RuleType = "KNOWN_BAD_HASH"
	RuleSuspiciousLineage RuleType = "SUSPICIOUS_PARENT_CHILD"
	RuleCanaryModify      RuleType = "CANARY_MODIFY"
)

type Rule struct {
	Type       RuleType
	Hash       string
	ParentName string
	ChildName  string
	CanaryPath string
}

type Alert struct {
	RuleType RuleType
	EventID  string
	Action   string
	Reason   string
}

type RuleStore struct {
	mu    sync.RWMutex
	rules []Rule
}

func NewRuleStore(rules ...Rule) *RuleStore {
	return &RuleStore{rules: append([]Rule(nil), rules...)}
}

func (s *RuleStore) Rules() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Rule(nil), s.rules...)
}

func (s *RuleStore) Add(rule Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = append(s.rules, rule)
}
