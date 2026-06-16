// Package policy provides the policy enforcement engine.
// Policies are pre-compiled into efficient match structures for hot-path evaluation.
package policy

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/flow"
)

// Engine evaluates active policies against flows.
type Engine struct {
	cfg        config.PolicyConfig
	rules      atomic.Value // []*CompiledRule
	ruleCount  atomic.Int64
	lastReload atomic.Value // time.Time
	mu         sync.RWMutex
}

// CompiledRule is a pre-processed policy rule optimized for matching.
type CompiledRule struct {
	ID          uint64
	Name        string
	Priority    int
	Action      string
	Enabled     bool

	// Fast-match fields
	UserGroup    string
	DeviceGroup  string
	AppCategory  string
	AppID        string
	SrcIP        string
	DstDomain    string

	// Time range
	TimeDays     []int  // 0=Mon, 6=Sun
	TimeStart    string // "08:00"
	TimeEnd      string // "17:30"

	// Conditions
	MinRiskScore     int
	MaxRiskScore     int
	DLPTriggered     bool
	MinAppConfidence int // Minimum app identification confidence to apply this rule (default 0 = no check)
	EvidenceRequired []string // Evidence types that must be present (e.g. ["sni", "dns"])

	// VPN / proxy conditions
	VPNDetected        bool    // Match only VPN-detected flows
	MinVPNProbability  float64 // Minimum VPN probability (0-1)
	VPNType            string  // Specific VPN type filter (empty = any)
}

// NewEngine creates a new policy engine.
func NewEngine(cfg config.PolicyConfig) *Engine {
	e := &Engine{cfg: cfg}
	e.rules.Store([]*CompiledRule{})
	e.lastReload.Store(time.Now())
	return e
}

// LoadRules replaces all active rules.
func (e *Engine) LoadRules(rules []*CompiledRule) {
	// Sort by priority descending
	sortRules(rules)
	e.rules.Store(rules)
	e.ruleCount.Store(int64(len(rules)))
	e.lastReload.Store(time.Now())
}

// Evaluate runs all matching policies and returns the first action.
// This is on the hot path — must be fast.
func (e *Engine) Evaluate(record *flow.FlowRecord) string {
	rules := e.rules.Load().([]*CompiledRule)
	if len(rules) == 0 {
		return "allow"
	}

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if e.matchRule(rule, record) {
			return rule.Action
		}
	}
	return "allow"
}

func (e *Engine) matchRule(rule *CompiledRule, record *flow.FlowRecord) bool {
	// App category/ID match
	if rule.AppCategory != "" && rule.AppCategory != record.AppCategory {
		return false
	}
	if rule.AppID != "" && rule.AppID != record.AppID {
		return false
	}

	// App confidence check — only apply rule if confidence meets minimum threshold
	if rule.MinAppConfidence > 0 && int(record.AppConfidence) < rule.MinAppConfidence {
		return false
	}

	// Evidence requirements — check that specified evidence types are present
	if len(rule.EvidenceRequired) > 0 && record.EvidenceChain != "" {
		for _, required := range rule.EvidenceRequired {
			found := false
			// Simple substring match in the evidence chain (format: "type:value|type:value|...")
			for _, part := range splitEvidenceChain(record.EvidenceChain) {
				if len(part) > len(required) && part[:len(required)] == required {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}

	// Risk score range
	score := int(record.RiskScore.Load())
	if rule.MinRiskScore > 0 && score < rule.MinRiskScore {
		return false
	}
	if rule.MaxRiskScore < 100 && score > rule.MaxRiskScore {
		return false
	}

	// Time range check
	if len(rule.TimeDays) > 0 {
		if !inTimeRange(rule.TimeDays, rule.TimeStart, rule.TimeEnd) {
			return false
		}
	}

	// VPN / proxy detection check
	if rule.VPNDetected && record.VPNProbability < rule.MinVPNProbability {
		return false
	}
	if rule.VPNType != "" && record.VPNType != rule.VPNType {
		return false
	}

	return true
}

// splitEvidenceChain splits a pipe-separated evidence chain into parts.
func splitEvidenceChain(chain string) []string {
	if chain == "" {
		return nil
	}
	parts := make([]string, 0, 8)
	start := 0
	for i := 0; i < len(chain); i++ {
		if chain[i] == '|' {
			parts = append(parts, chain[start:i])
			start = i + 1
		}
	}
	if start < len(chain) {
		parts = append(parts, chain[start:])
	}
	return parts
}

func inTimeRange(days []int, start, end string) bool {
	now := time.Now()
	weekday := int(now.Weekday())
	if weekday == 0 {
		weekday = 6 // Sunday mapping
	} else {
		weekday--
	}

	dayMatch := false
	for _, d := range days {
		if d == weekday {
			dayMatch = true
			break
		}
	}
	if !dayMatch {
		return false
	}

	currentMinutes := now.Hour()*60 + now.Minute()
	startMin := parseMinutes(start)
	endMin := parseMinutes(end)

	if startMin <= endMin {
		return currentMinutes >= startMin && currentMinutes <= endMin
	}
	return currentMinutes >= startMin || currentMinutes <= endMin
}

func parseMinutes(t string) int {
	h, m := 0, 0
	_, _ = fmt.Sscanf(t, "%d:%d", &h, &m)
	return h*60 + m
}

func sortRules(rules []*CompiledRule) {
	for i := 0; i < len(rules); i++ {
		for j := i + 1; j < len(rules); j++ {
			if rules[j].Priority > rules[i].Priority {
				rules[i], rules[j] = rules[j], rules[i]
			}
		}
	}
}
