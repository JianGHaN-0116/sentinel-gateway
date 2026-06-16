// Package dlp provides Data Loss Prevention detection.
package dlp

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"sync"

	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/flow"
)

// Detector scans traffic payloads for sensitive data patterns.
type Detector struct {
	cfg      config.DLPConfig
	rules    []*CompiledDLPRule
	rulesMu  sync.RWMutex
}

// CompiledDLPRule is a pre-compiled DLP detection rule.
type CompiledDLPRule struct {
	ID            uint64
	Name          string
	RuleType      string // regex, keyword, key_pattern
	SensitiveType string
	RiskLevel     string
	Action        string
	Regex         *regexp.Regexp
	Keywords      [][]byte
}

// DLPHit represents a detected sensitive data event.
type DLPHit struct {
	TraceID        string
	UserID         string
	DeviceID       string
	SrcIP          string
	DstIP          string
	DstDomain      string
	AppID          string
	SensitiveType  string
	SensitiveCount int
	RiskLevel      string
	Action         string
	EvidenceHash   string
	MaskedExcerpt  string
}

// NewDetector creates a new DLP detector.
func NewDetector(cfg config.DLPConfig) *Detector {
	return &Detector{
		cfg:   cfg,
		rules: make([]*CompiledDLPRule, 0, 100),
	}
}

// LoadRules loads compiled DLP rules.
func (d *Detector) LoadRules(rules []*CompiledDLPRule) {
	d.rulesMu.Lock()
	defer d.rulesMu.Unlock()
	d.rules = rules
}

// Scan checks a payload against all active DLP rules.
func (d *Detector) Scan(record *flow.FlowRecord, payload []byte) *DLPHit {
	if !d.cfg.Enabled || len(payload) == 0 {
		return nil
	}
	d.rulesMu.RLock()
	rules := d.rules
	d.rulesMu.RUnlock()
	if len(rules) == 0 {
		return nil
	}

	scanLen := len(payload)
	if scanLen > d.cfg.MaxPayloadScan {
		scanLen = d.cfg.MaxPayloadScan
	}
	data := payload[:scanLen]

	var worstHit *DLPHit
	for _, rule := range rules {
		hit := d.checkRule(rule, record, data)
		if hit != nil {
			if worstHit == nil || severityOrder(hit.RiskLevel) > severityOrder(worstHit.RiskLevel) {
				worstHit = hit
				if hit.Action == "block" {
					return worstHit
				}
			}
		}
	}
	return worstHit
}

func (d *Detector) checkRule(rule *CompiledDLPRule, record *flow.FlowRecord, data []byte) *DLPHit {
	var matches int
	var excerpt string

	switch rule.RuleType {
	case "regex", "key_pattern":
		if rule.Regex != nil {
			found := rule.Regex.FindAll(data, 10)
			matches = len(found)
			if matches > 0 {
				excerpt = maskValue(string(found[0]), rule.SensitiveType)
			}
		}
	case "keyword":
		for _, kw := range rule.Keywords {
			if idx := indexBytes(data, kw); idx >= 0 {
				matches++
				end := idx + len(kw)
				if end > len(data) {
					end = len(data)
				}
				excerpt = maskValue(string(data[idx:end]), rule.SensitiveType)
			}
		}
	}

	if matches == 0 {
		return nil
	}

	hash := sha256.Sum256(data[:min(128, len(data))])
	return &DLPHit{
		TraceID:        record.TraceID,
		UserID:         record.UserID,
		DeviceID:       record.DeviceID,
		AppID:          record.AppID,
		SensitiveType:  rule.SensitiveType,
		SensitiveCount: matches,
		RiskLevel:      rule.RiskLevel,
		Action:         rule.Action,
		EvidenceHash:   fmt.Sprintf("%x", hash[:8]),
		MaskedExcerpt:  excerpt,
	}
}

func severityOrder(level string) int {
	switch level {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func maskValue(value, sType string) string {
	if len(value) <= 4 {
		return "****"
	}
	switch sType {
	case "id_card":
		if len(value) >= 18 {
			return value[:4] + "**********" + value[14:]
		}
	case "phone":
		if len(value) >= 11 {
			return value[:3] + "****" + value[7:]
		}
	case "email":
		for i, c := range value {
			if c == '@' && i > 2 {
				return value[:2] + "***" + value[i:]
			}
		}
	}
	if len(value) > 6 {
		return value[:4] + "****" + value[len(value)-2:]
	}
	return "****"
}

func indexBytes(data, sub []byte) int {
	if len(sub) == 0 || len(sub) > len(data) {
		return -1
	}
	for i := 0; i <= len(data)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			if data[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
