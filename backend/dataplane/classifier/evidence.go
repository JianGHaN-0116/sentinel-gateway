// Package classifier — multi-evidence fusion scoring engine.
//
// This is the core upgrade from "first-match-wins" to evidence-weighted scoring.
// Each flow collects evidence from multiple sources (DNS, SNI, HTTP Host, URL,
// cert, JA3/JA4, IP, port, L7 dict, local rules), then the scoring engine
// computes a confidence score and selects the best candidate app.
//
// Confidence thresholds (per featureplan.md §5.2):
//
//	≥90  → high_confidence  → can block, rate_limit, audit
//	75-89 → trusted          → can rate_limit, alert; cautious block
//	60-74 → weak             → audit only; no block
//	40-59 → suspected        → pending confirmation queue
//	 <40 → unknown           → log only
package classifier

import (
	"sort"
	"strings"
	"sync"
)

// EvidenceType classifies the source of an identification clue.
type EvidenceType string

const (
	EvidenceDNS        EvidenceType = "dns"
	EvidenceSNI        EvidenceType = "sni"
	EvidenceHTTPHost   EvidenceType = "http_host"
	EvidenceURL        EvidenceType = "url"
	EvidenceCert       EvidenceType = "cert"
	EvidenceJA3        EvidenceType = "ja3"
	EvidenceJA4        EvidenceType = "ja4"
	EvidenceIP         EvidenceType = "ip"
	EvidencePort       EvidenceType = "port"
	EvidenceL7Dict     EvidenceType = "l7_dict"
	EvidenceBehavior   EvidenceType = "behavior"
	EvidenceLocalRule  EvidenceType = "local_rule"
	EvidenceOAFRule    EvidenceType = "oaf_rule"
)

// ConfidenceLevel maps a confidence score to a human-readable level.
type ConfidenceLevel string

const (
	ConfHigh      ConfidenceLevel = "high_confidence" // ≥90
	ConfTrusted   ConfidenceLevel = "trusted"         // 75-89
	ConfWeak      ConfidenceLevel = "weak"            // 60-74
	ConfSuspected ConfidenceLevel = "suspected"       // 40-59
	ConfUnknown   ConfidenceLevel = "unknown"         // <40
)

// defaultWeights maps each evidence type to its base weight (per featureplan.md §5.1).
var defaultWeights = map[EvidenceType]int{
	EvidenceLocalRule: 50, // Admin-confirmed local rules — highest priority
	EvidenceHTTPHost:  45, // Plaintext HTTP Host header — strong
	EvidenceURL:       45, // Plaintext URL path — strong
	EvidenceSNI:       40, // TLS SNI — strong for HTTPS
	EvidenceDNS:       35, // DNS association — strong, needs TTL validation
	EvidenceL7Dict:    30, // L7 byte-offset match — effective for private protocols
	EvidenceCert:      20, // Certificate SAN/CN — auxiliary
	EvidenceJA3:       15, // JA3 client fingerprint — auxiliary
	EvidenceJA4:       15, // JA4 client fingerprint — auxiliary
	EvidenceBehavior:  15, // Behavioral model — video/download/cloud effective
	EvidenceIP:        10, // IP prefix — weak (CDN collision)
	EvidencePort:       5, // Port number — very weak, coarse classification only
	EvidenceOAFRule:   15, // OAF-compatible rule baseline evidence
}

// ─── Data Structures ────────────────────────────────────────────────────

// EvidenceItem is a single piece of identification evidence.
type EvidenceItem struct {
	Type    EvidenceType `json:"type"`
	Value   string       `json:"value"`   // The matched value (domain, hash, IP, etc.)
	Weight  int          `json:"weight"`  // Effective weight used in scoring
	AppID   string       `json:"app_id"`  // Which candidate app this evidence supports
	AppName string       `json:"app_name,omitempty"`
	Matched bool         `json:"matched"` // Whether this evidence type was found
}

// CandidateApp is a scored application candidate.
type CandidateApp struct {
	AppID      string          `json:"app_id"`
	AppName    string          `json:"app_name"`
	Category   string          `json:"category"`
	RiskLevel  string          `json:"risk_level"`
	Score      int             `json:"score"`      // Raw accumulated score
	Confidence int             `json:"confidence"` // Normalized 0-100 confidence
	Evidence   []EvidenceItem  `json:"evidence"`   // Evidence supporting this candidate
}

// EvidenceResult is the final fusion output for a flow.
type EvidenceResult struct {
	AppID         string          `json:"app_id"`
	AppName       string          `json:"app_name"`
	Category      string          `json:"category"`
	RiskLevel     string          `json:"risk_level"`
	Confidence    int             `json:"confidence"`     // 0-100
	Level         ConfidenceLevel `json:"level"`          // Confidence level label
	EvidenceChain []EvidenceItem  `json:"evidence_chain"` // All collected evidence
	MatchedRules  []string        `json:"matched_rules"`  // Rule IDs that matched
	Candidates    []CandidateApp  `json:"candidates,omitempty"` // Alternative candidates
}

// ScoringEngine fuses multiple evidence sources into a confidence score.
type ScoringEngine struct {
	mu            sync.RWMutex
	weights       map[EvidenceType]int
	localRules    *LocalRuleIndex          // Highest-priority local calibration rules
	maxCandidates int                      // Max number of alternative candidates to track
}

// NewScoringEngine creates a new multi-evidence scoring engine.
func NewScoringEngine() *ScoringEngine {
	w := make(map[EvidenceType]int, len(defaultWeights))
	for k, v := range defaultWeights {
		w[k] = v
	}
	return &ScoringEngine{
		weights:       w,
		maxCandidates: 8,
	}
}

// SetWeights overrides the evidence weights (for admin tuning).
func (se *ScoringEngine) SetWeights(w map[EvidenceType]int) {
	se.mu.Lock()
	defer se.mu.Unlock()
	for k, v := range w {
		se.weights[k] = v
	}
}

// SetLocalRules sets the local calibration rule index.
func (se *ScoringEngine) SetLocalRules(idx *LocalRuleIndex) {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.localRules = idx
}

// ─── Evidence Collection ────────────────────────────────────────────────

// EvidenceCollector accumulates evidence items during flow classification.
type EvidenceCollector struct {
	items []EvidenceItem
}

// NewEvidenceCollector creates an empty evidence collector.
func NewEvidenceCollector() *EvidenceCollector {
	return &EvidenceCollector{
		items: make([]EvidenceItem, 0, 16),
	}
}

// Add appends an evidence item to the collector.
func (ec *EvidenceCollector) Add(typ EvidenceType, value string, appID, appName string, matched bool) {
	if matched {
		ec.items = append(ec.items, EvidenceItem{
			Type:    typ,
			Value:   value,
			AppID:   appID,
			AppName: appName,
			Matched: true,
		})
	}
}

// AddWithWeight appends an evidence item with explicit weight.
func (ec *EvidenceCollector) AddWithWeight(typ EvidenceType, value string, weight int, appID, appName string) {
	ec.items = append(ec.items, EvidenceItem{
		Type:    typ,
		Value:   value,
		Weight:  weight,
		AppID:   appID,
		AppName: appName,
		Matched: true,
	})
}

// Items returns all collected evidence items.
func (ec *EvidenceCollector) Items() []EvidenceItem {
	return ec.items
}

// Reset clears all collected evidence.
func (ec *EvidenceCollector) Reset() {
	ec.items = ec.items[:0]
}

// ─── Scoring ────────────────────────────────────────────────────────────

// Score computes the final EvidenceResult from collected evidence.
func (se *ScoringEngine) Score(collector *EvidenceCollector) *EvidenceResult {
	se.mu.RLock()
	weights := se.weights
	localRules := se.localRules
	se.mu.RUnlock()

	evidence := collector.Items()
	if len(evidence) == 0 {
		return &EvidenceResult{
			AppID:      "unknown",
			AppName:    "Unknown",
			Category:   "unknown",
			RiskLevel:  "low",
			Confidence: 0,
			Level:      ConfUnknown,
		}
	}

	// 1. Check local rules first — they have highest priority
	if localRules != nil {
		if lr := se.matchLocalRules(localRules, evidence); lr != nil {
			return lr
		}
	}

	// 2. Group evidence by candidate AppID
	type candidateScore struct {
		appID    string
		appName  string
		category string
		risk     string
		score    int
		ev       []EvidenceItem
	}
	candidates := make(map[string]*candidateScore)

	for _, item := range evidence {
		if item.AppID == "" || item.AppID == "unknown" {
			continue
		}
		w := item.Weight
		if w == 0 {
			w = weights[item.Type]
			if w == 0 {
				w = 5 // fallback
			}
		}

		cs, ok := candidates[item.AppID]
		if !ok {
			cs = &candidateScore{
				appID:    item.AppID,
				appName:  item.AppName,
				category: "",
				risk:     "medium",
				ev:       make([]EvidenceItem, 0, 4),
			}
			candidates[item.AppID] = cs
		}
		cs.score += w
		cs.ev = append(cs.ev, item)
		// Update name/category/risk from strongest evidence (highest weight)
		if item.AppName != "" && (cs.appName == "" || w > weights[EvidencePort]) {
			cs.appName = item.AppName
		}
	}

	if len(candidates) == 0 {
		return &EvidenceResult{
			AppID:         "unknown",
			AppName:       "Unknown",
			Category:      "unknown",
			RiskLevel:     "low",
			Confidence:    0,
			Level:         ConfUnknown,
			EvidenceChain: evidence,
		}
	}

	// 3. Convert to slice and sort by score descending
	sorted := make([]*candidateScore, 0, len(candidates))
	for _, cs := range candidates {
		sorted = append(sorted, cs)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].score > sorted[j].score
	})

	// 4. Apply conflict penalty — if top candidates have similar scores from
	//    different evidence sources, reduce confidence.
	topScore := sorted[0].score
	conflictPenalty := 0

	if len(sorted) >= 2 {
		secondScore := sorted[1].score
		if secondScore > 0 && topScore > 0 {
			ratio := float64(secondScore) / float64(topScore)
			if ratio > 0.8 {
				conflictPenalty = 20 // Very close runner-up — likely CDN collision
			} else if ratio > 0.6 {
				conflictPenalty = 10
			} else if ratio > 0.4 {
				conflictPenalty = 5
			}
		}
	}

	// 5. Normalize to 0-100
	//    A single strong evidence (SNI=40) should give ~50% confidence.
	//    Two strong evidence sources (SNI+DNS=75) should give ~93%.
	//    Using 80 as ceiling: single evidence ≈ 50%, dual evidence ≈ 93%.
	maxPossibleScore := 80
	rawScore := topScore - conflictPenalty
	if rawScore < 0 {
		rawScore = 0
	}
	confidence := rawScore * 100 / maxPossibleScore
	if confidence > 100 {
		confidence = 100
	}

	// 6. Determine confidence level
	level := confidenceToLevel(confidence)

	// 7. Build alternative candidates list
	candidateList := make([]CandidateApp, 0, len(sorted))
	for _, cs := range sorted {
		candConf := cs.score * 100 / maxPossibleScore
		if candConf > 100 {
			candConf = 100
		}
		candidateList = append(candidateList, CandidateApp{
			AppID:      cs.appID,
			AppName:    cs.appName,
			Category:   cs.category,
			Score:      cs.score,
			Confidence: candConf,
			Evidence:   cs.ev,
		})
	}

	// 8. Find category/risk from FeatureIndex or evidence — the classifier
	//    will fill these in; here we use what we have.
	top := sorted[0]
	category := top.category
	riskLevel := top.risk
	// Try to get category/risk from the evidence
	if category == "" {
		for _, ev := range top.ev {
			if ev.AppName != "" {
				// Category/risk will be enriched by the caller via FeatureIndex
				break
			}
		}
	}

	// Collect rule IDs
	ruleIDs := make([]string, 0, len(evidence))
	for _, ev := range evidence {
		ruleIDs = append(ruleIDs, string(ev.Type)+":"+ev.Value)
	}

	return &EvidenceResult{
		AppID:         top.appID,
		AppName:       top.appName,
		Category:      category,
		RiskLevel:     riskLevel,
		Confidence:    confidence,
		Level:         level,
		EvidenceChain: evidence,
		MatchedRules:  ruleIDs,
		Candidates:    candidateList,
	}
}

func (se *ScoringEngine) matchLocalRules(idx *LocalRuleIndex, evidence []EvidenceItem) *EvidenceResult {
	if idx == nil {
		return nil
	}

	// Collect all host/SNI/DNS values from evidence
	var hosts []string
	var ja3s []string
	for _, item := range evidence {
		switch item.Type {
		case EvidenceDNS, EvidenceSNI, EvidenceHTTPHost:
			if item.Value != "" {
				hosts = append(hosts, item.Value)
			}
		case EvidenceJA3, EvidenceJA4:
			if item.Value != "" {
				ja3s = append(ja3s, item.Value)
			}
		}
	}

	// Check local rules (they have highest priority)
	if match := idx.Match(hosts, ja3s); match != nil {
		return &EvidenceResult{
			AppID:      match.AppID,
			AppName:    match.AppName,
			Category:   match.Category,
			RiskLevel:  match.RiskLevel,
			Confidence: match.Confidence,
			Level:      confidenceToLevel(match.Confidence),
			EvidenceChain: append(evidence, EvidenceItem{
				Type:    EvidenceLocalRule,
				Value:   match.RuleID,
				Weight:  defaultWeights[EvidenceLocalRule],
				AppID:   match.AppID,
				AppName: match.AppName,
				Matched: true,
			}),
			MatchedRules: []string{"local:" + match.RuleID},
		}
	}

	return nil
}

// ─── Confidence Helpers ─────────────────────────────────────────────────

// confidenceToLevel maps a numeric confidence to a level string.
func confidenceToLevel(conf int) ConfidenceLevel {
	switch {
	case conf >= 90:
		return ConfHigh
	case conf >= 75:
		return ConfTrusted
	case conf >= 60:
		return ConfWeak
	case conf >= 40:
		return ConfSuspected
	default:
		return ConfUnknown
	}
}

// IsBlockable returns true when the confidence is high enough to block.
func IsBlockable(conf int, threshold int) bool {
	return conf >= threshold && conf >= 85
}

// IsActionable returns true when the confidence supports rate-limiting or alerting.
func IsActionable(conf int) bool {
	return conf >= 75
}

// ─── Utility ────────────────────────────────────────────────────────────

// ExtractHost extracts the base domain or full host from a value.
func ExtractHost(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	// Strip protocol prefix if present
	if after, ok := strings.CutPrefix(value, "https://"); ok {
		value = after
	} else if after, ok := strings.CutPrefix(value, "http://"); ok {
		value = after
	}
	// Strip path
	if idx := strings.Index(value, "/"); idx >= 0 {
		value = value[:idx]
	}
	// Strip port
	if idx := strings.LastIndex(value, ":"); idx >= 0 {
		// Only strip if it looks like a port number
		port := value[idx+1:]
		isPort := true
		for _, c := range port {
			if c < '0' || c > '9' {
				isPort = false
				break
			}
		}
		if isPort {
			value = value[:idx]
		}
	}
	return value
}
