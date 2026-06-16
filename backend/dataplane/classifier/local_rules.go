// Package classifier — local calibration rule engine.
//
// Local rules are admin-defined corrections that override or boost
// the multi-evidence fusion engine. They have the highest priority (weight 50)
// and can force a specific app identification when certain evidence patterns
// are detected.
//
// Priority hierarchy (per featureplan.md §9.4):
//
//	Admin manual rules > Local calibration rules > Enterprise whitelist/blacklist >
//	DNS/SNI strong evidence > OAF-compatible feature rules > IP/port weak evidence
//
// Rules are stored in PostgreSQL (local_app_rules table) and loaded into
// this in-memory index for hot-path matching.
package classifier

import (
	"strings"
	"sync"
)

// ─── Local Rule Data Structures ─────────────────────────────────────────

// LocalRule is a single admin-defined calibration rule.
type LocalRule struct {
	ID              uint64
	RuleName        string
	AppID           string
	AppName         string
	Category        string
	RiskLevel       string
	MatcherType     string // domain, sni, ja3, ja4, ip, cert
	MatcherValue    string // The pattern to match
	ConfidenceBoost int    // How much confidence to add (default 30)
	Status          string // active, testing, disabled
	HitCount        int64
}

// LocalRuleIndex is a fast-match index for admin-defined local calibration rules.
// These rules have the highest priority in the evidence fusion engine.
type LocalRuleIndex struct {
	mu sync.RWMutex

	rules          []*LocalRule            // All loaded rules
	byDomainSuffix map[string][]*LocalRule // domain suffix → rules (for host matching)
	byExactJA3     map[string][]*LocalRule // exact JA3 hash → rules
	byExactSNI     map[string][]*LocalRule // exact SNI → rules

	activeCount int
	totalCount  int
}

// NewLocalRuleIndex creates an empty local rule index.
func NewLocalRuleIndex() *LocalRuleIndex {
	return &LocalRuleIndex{
		rules:          make([]*LocalRule, 0, 256),
		byDomainSuffix: make(map[string][]*LocalRule, 128),
		byExactJA3:     make(map[string][]*LocalRule, 64),
		byExactSNI:     make(map[string][]*LocalRule, 64),
	}
}

// LoadRules replaces all local rules with a new set.
func (idx *LocalRuleIndex) LoadRules(rules []*LocalRule) {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	idx.rules = make([]*LocalRule, 0, len(rules))
	idx.byDomainSuffix = make(map[string][]*LocalRule, len(rules))
	idx.byExactJA3 = make(map[string][]*LocalRule, len(rules)/2)
	idx.byExactSNI = make(map[string][]*LocalRule, len(rules)/2)

	active := 0
	for _, rule := range rules {
		if rule.Status != "active" && rule.Status != "testing" {
			continue
		}
		idx.rules = append(idx.rules, rule)
		active++

		switch rule.MatcherType {
		case "domain", "sni":
			// Index by suffix: store rules keyed by the domain pattern
			suffix := strings.ToLower(rule.MatcherValue)
			idx.byDomainSuffix[suffix] = append(idx.byDomainSuffix[suffix], rule)
			// Also index by parent domain (e.g., "qq.com" from "*.qq.com")
			if len(suffix) > 2 && suffix[0] == '*' && suffix[1] == '.' {
				parent := suffix[2:]
				idx.byDomainSuffix[parent] = append(idx.byDomainSuffix[parent], rule)
			}
		case "ja3":
			val := strings.ToLower(rule.MatcherValue)
			idx.byExactJA3[val] = append(idx.byExactJA3[val], rule)
		case "ja4":
			val := strings.ToLower(rule.MatcherValue)
			idx.byExactJA3[val] = append(idx.byExactJA3[val], rule)
		case "cert":
			val := strings.ToLower(rule.MatcherValue)
			idx.byDomainSuffix[val] = append(idx.byDomainSuffix[val], rule)
		}
	}

	idx.activeCount = active
	idx.totalCount = len(rules)
}

// Match checks all local rules against the provided evidence values.
// Returns the highest-confidence match or nil if no rule matches.
func (idx *LocalRuleIndex) Match(hosts []string, ja3s []string) *LocalRuleMatch {
	if idx == nil {
		return nil
	}

	idx.mu.RLock()
	defer idx.mu.RUnlock()

	if idx.activeCount == 0 {
		return nil
	}

	var bestMatch *LocalRuleMatch

	// Check host-based rules (domain/sni/cert matcher types)
	for _, host := range hosts {
		hostLower := strings.ToLower(host)
		// Try each level of the domain hierarchy
		parts := strings.Split(hostLower, ".")
		for i := 0; i < len(parts); i++ {
			suffix := strings.Join(parts[i:], ".")
			if rules, ok := idx.byDomainSuffix[suffix]; ok {
				for _, rule := range rules {
					match := idx.ruleToMatch(rule)
					if bestMatch == nil || match.Confidence > bestMatch.Confidence {
						bestMatch = match
					}
				}
			}
		}
		// Also try the full host
		if rules, ok := idx.byDomainSuffix[hostLower]; ok {
			for _, rule := range rules {
				match := idx.ruleToMatch(rule)
				if bestMatch == nil || match.Confidence > bestMatch.Confidence {
					bestMatch = match
				}
			}
		}
	}

	// Check JA3/JA4-based rules
	for _, ja3 := range ja3s {
		ja3Lower := strings.ToLower(ja3)
		if rules, ok := idx.byExactJA3[ja3Lower]; ok {
			for _, rule := range rules {
				match := idx.ruleToMatch(rule)
				if bestMatch == nil || match.Confidence > bestMatch.Confidence {
					bestMatch = match
				}
			}
		}
	}

	return bestMatch
}

func (idx *LocalRuleIndex) ruleToMatch(rule *LocalRule) *LocalRuleMatch {
	confidence := 50 + rule.ConfidenceBoost
	if confidence > 100 {
		confidence = 100
	}
	if confidence < 50 {
		confidence = 50 // Local rules have minimum 50 confidence
	}
	return &LocalRuleMatch{
		RuleID:     rule.RuleName,
		AppID:      rule.AppID,
		AppName:    rule.AppName,
		Category:   rule.Category,
		RiskLevel:  rule.RiskLevel,
		Confidence: confidence,
	}
}

// Stats returns index statistics.
func (idx *LocalRuleIndex) Stats() map[string]interface{} {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	return map[string]interface{}{
		"active_rules":      idx.activeCount,
		"total_rules":       idx.totalCount,
		"domain_suffix_keys": len(idx.byDomainSuffix),
		"ja3_keys":          len(idx.byExactJA3),
	}
}

// GetRule returns a specific rule by ID (for testing/debugging).
func (idx *LocalRuleIndex) GetRule(ruleID uint64) *LocalRule {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	for _, r := range idx.rules {
		if r.ID == ruleID {
			return r
		}
	}
	return nil
}

// LocalRuleMatch is the result of a successful local rule match.
type LocalRuleMatch struct {
	RuleID     string
	AppID      string
	AppName    string
	Category   string
	RiskLevel  string
	Confidence int
}
