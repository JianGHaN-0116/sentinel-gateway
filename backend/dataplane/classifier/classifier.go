// Package classifier implements application identification.
// Uses DNS, SNI, HTTP Host, port, JA3/JA4, L7 signatures, certificate fields,
// and behavioral analysis with multi-evidence fusion scoring.
//
// Architecture (post-upgrade):
//
//	Packet → evidence collection (DNS cache, SNI, HTTP Host, URL, port,
//	         L7 dict, JA3, feature index) → ScoringEngine → EvidenceResult
//	         → flow record update (AppID, Category, Confidence, EvidenceChain)
//
// No longer "first-match-wins". Every evidence source contributes a weighted
// vote, and the classifier selects the candidate with the highest fused score.
package classifier

import (
	"bytes"
	"fmt"
	"strings"
	"sync"

	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/flow"
)

// Engine identifies applications from flow metadata using multi-evidence fusion.
type Engine struct {
	cfg            config.ClassifierConfig
	index          *FeatureIndex              // OAF-based fast-match index (candidate generator)
	signatures     map[string][]*AppSignature // matcher_type → signatures (DB-loaded fallback)
	hasL7Sig       map[string]bool             // app_id → has domain/SNI/payload/url signature

	// Post-upgrade: multi-evidence fusion components
	scorer    *ScoringEngine              // Evidence-weighted scoring engine
	dnsCache  *DNSCache                   // DNS association cache
	cache     sync.Map                    // cache[serverName+port] → AppResult

	mu             sync.RWMutex
}

// AppSignature is a single application identification rule.
type AppSignature struct {
	AppID        string
	AppName      string
	Category     string
	RiskLevel    string
	MatcherType  string // domain, sni, url, port, ip, l7_payload, ja3, ja4, quic, cert, behavior, local
	MatcherValue string
	Priority     int
	Weight       int // New: evidence weight for this signature (0 = use default)
	ConfBase     int // New: base confidence contribution for this signature
	Source       string // New: oaf_compatible, manual, ai_suggested, feedback, local
}

// AppResult is the classification output (extended with confidence and evidence).
type AppResult struct {
	AppID         string   `json:"app_id"`
	AppName       string   `json:"app_name"`
	Category      string   `json:"category"`
	RiskLevel     string   `json:"risk_level"`
	Confidence    int      `json:"confidence"`     // 0-100
	Level         string   `json:"level"`          // high_confidence, trusted, weak, suspected, unknown
	EvidenceChain []string `json:"evidence_chain"` // Human-readable evidence descriptions
}

// PacketMeta contains per-packet metadata for classification.
type PacketMeta struct {
	DstPort    uint16
	Payload    []byte
	PayloadLen int
}

// FlowMeta contains additional flow-level metadata for evidence collection.
type FlowMeta struct {
	SrcIP       string
	DstIP       string
	SrcMAC      string
	ServerName  string // TLS SNI or HTTP Host
	DNSQuery    string
	JA3Hash     string
	JA4Hash     string
	ALPN        string
	CertSubject string
	CertIssuer   string
	HTTPURI     string
	HTTPMethod  string
	Protocol    string // "tcp" or "udp"
}

// NewEngine creates a new application classifier with multi-evidence fusion.
func NewEngine(cfg config.ClassifierConfig) *Engine {
	e := &Engine{
		cfg:        cfg,
		index:      NewFeatureIndex(),
		signatures: make(map[string][]*AppSignature),
		hasL7Sig:   make(map[string]bool),
		scorer:     NewScoringEngine(),
		dnsCache:   NewDNSCache(500000, 3600), // 500K entries, 1h max TTL
	}
	e.signatures["domain"] = make([]*AppSignature, 0, 10000)
	e.signatures["sni"] = make([]*AppSignature, 0, 10000)
	e.signatures["port"] = make([]*AppSignature, 0, 1000)
	e.signatures["ip"] = make([]*AppSignature, 0, 5000)
	e.signatures["l7_payload"] = make([]*AppSignature, 0, 5000)
	e.signatures["ja3"] = make([]*AppSignature, 0, 5000)
	e.signatures["url"] = make([]*AppSignature, 0, 5000)
	e.signatures["cert"] = make([]*AppSignature, 0, 5000)
	return e
}

// DNSCache returns the engine's DNS association cache (for the pipeline to feed DNS events).
func (e *Engine) DNSCache() *DNSCache {
	return e.dnsCache
}

// ScoringEngine returns the evidence scoring engine.
func (e *Engine) ScoringEngine() *ScoringEngine {
	return e.scorer
}

// SetLocalRules sets the local calibration rule index on the scoring engine.
func (e *Engine) SetLocalRules(idx *LocalRuleIndex) {
	e.scorer.SetLocalRules(idx)
}

// LoadOAFIndex loads an OAF-parsed feature library into the fast-match index.
func (e *Engine) LoadOAFIndex(lib interface{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
}

// SetFeatureIndex sets the pre-built feature index.
func (e *Engine) SetFeatureIndex(idx *FeatureIndex) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.index = idx
}

// FeatureIndex returns the current feature index (for management queries).
func (e *Engine) FeatureIndex() *FeatureIndex {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.index
}

// LoadSignatures bulk-loads application signatures into the engine.
func (e *Engine) LoadSignatures(sigs []*AppSignature) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Reset state
	for k := range e.signatures {
		e.signatures[k] = e.signatures[k][:0]
	}
	e.hasL7Sig = make(map[string]bool)

	for _, sig := range sigs {
		if existing, ok := e.signatures[sig.MatcherType]; ok {
			e.signatures[sig.MatcherType] = append(existing, sig)
		}
		// Track which apps have domain/SNI/payload/url signatures —
		// these apps should NOT be matched on port alone.
		switch sig.MatcherType {
		case "domain", "sni", "l7_payload", "url":
			e.hasL7Sig[sig.AppID] = true
		}
	}
}

// Classify identifies the application for a flow using multi-evidence fusion.
// This replaces the old first-match-wins approach with evidence collection + scoring.
func (e *Engine) Classify(record *flow.FlowRecord, pkt *PacketMeta) {
	// Build FlowMeta from the flow record
	fm := FlowMeta{
		SrcIP:       netIPFrom16Str(record.Key.SrcIP),
		DstIP:       netIPFrom16Str(record.Key.DstIP),
		SrcMAC:      macToHexStr(record.SrcMAC),
		ServerName:  record.ServerName,
		DNSQuery:    record.DNSQuery,
		JA3Hash:     record.JA3Hash,
		JA4Hash:     record.JA4Hash,
		ALPN:        record.ALPN,
		CertSubject: record.CertSubject,
		CertIssuer:  record.CertIssuer,
		Protocol:    protoNumToStr(record.Key.Protocol),
	}

	result := e.classifyWithEvidence(fm, pkt)

	// Update flow record with fusion result
	if result != nil && result.AppID != "" {
		record.AppID = result.AppID
		record.AppCategory = result.Category
		if result.Confidence >= 0 {
			record.AppConfidence = uint8(result.Confidence)
		}
		// Store evidence chain and matched rules as comma-separated strings
		if len(result.EvidenceChain) > 0 {
			record.EvidenceChain = formatEvidenceChain(result.EvidenceChain)
		}
		if len(result.MatchedRules) > 0 {
			record.MatchedRuleIDs = strings.Join(result.MatchedRules, "|")
		}
	}
}

// formatEvidenceChain converts evidence items into a pipe-separated string.
func formatEvidenceChain(items []EvidenceItem) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = string(item.Type) + ":" + item.Value
	}
	return strings.Join(parts, "|")
}

// classifyWithEvidence performs full multi-evidence collection and fusion.
func (e *Engine) classifyWithEvidence(fm FlowMeta, pkt *PacketMeta) *EvidenceResult {
	collector := NewEvidenceCollector()

	// ─── Evidence Source 1: DNS Association Cache ─────────────────
	if e.cfg.EnableDNS {
		e.collectDNSEvidence(collector, fm)
	}

	// ─── Evidence Source 2: OAF FeatureIndex fast path ────────────
	e.mu.RLock()
	idx := e.index
	e.mu.RUnlock()

	if idx != nil {
		e.collectFeatureIndexEvidence(collector, idx, fm, pkt)
	}

	// ─── Evidence Source 3: SNI / TLS ServerName ─────────────────
	if e.cfg.EnableSNI && fm.ServerName != "" {
		e.collectSNIEvidence(collector, fm.ServerName)
	}

	// ─── Evidence Source 4: HTTP Host / URI ──────────────────────
	if fm.ServerName != "" && fm.HTTPMethod != "" {
		// Already have HTTP Host in ServerName
		e.collectHTTPEvidence(collector, fm)
	}

	// ─── Evidence Source 5: URL path (from payload) ──────────────
	if len(pkt.Payload) > 0 {
		e.collectURLEvidence(collector, pkt.Payload)
	}

	// ─── Evidence Source 6: L7 Payload Dict ──────────────────────
	if e.cfg.EnableL7Payload && len(pkt.Payload) > 0 {
		e.collectL7Evidence(collector, idx, pkt.Payload)
	}

	// ─── Evidence Source 7: Port ─────────────────────────────────
	e.collectPortEvidence(collector, pkt.DstPort, fm.Protocol)

	// ─── Evidence Source 8: JA3/JA4 ──────────────────────────────
	if e.cfg.EnableJA3 {
		if fm.JA3Hash != "" {
			e.collectJA3Evidence(collector, fm.JA3Hash)
		}
		if fm.JA4Hash != "" {
			e.collectJA4Evidence(collector, fm.JA4Hash)
		}
	}

	// ─── Evidence Source 9: Certificate ──────────────────────────
	if fm.CertSubject != "" || fm.CertIssuer != "" {
		e.collectCertEvidence(collector, fm)
	}

	// ─── Evidence Source 10: IP Prefix ───────────────────────────
	if fm.DstIP != "" {
		e.collectIPEvidence(collector, fm.DstIP)
	}

	// ─── Fuse all evidence ───────────────────────────────────────
	result := e.scorer.Score(collector)

	// Enrich category/risk from FeatureIndex if available
	if result.AppID != "" && idx != nil {
		if app := idx.GetApp(result.AppID); app != nil {
			if result.AppName == "" {
				result.AppName = app.AppName
			}
			if result.Category == "" {
				result.Category = app.Category
			}
			if result.RiskLevel == "" {
				result.RiskLevel = app.RiskLevel
			}
		}
	}

	return result
}

// ─── Evidence Collectors ────────────────────────────────────────────────

func (e *Engine) collectDNSEvidence(collector *EvidenceCollector, fm FlowMeta) {
	// 1. Check DNS cache: srcIP → dstIP association (from DNS responses)
	if fm.SrcIP != "" && fm.DstIP != "" {
		if domain, found := e.dnsCache.Lookup(fm.SrcIP, fm.DstIP); found {
			// Check for app candidates for this domain
			apps := e.dnsCache.LookupAppCandidates(domain)
			if len(apps) > 0 {
				for _, appID := range apps {
					appName := ""
					e.mu.RLock()
					if idx := e.index; idx != nil {
						if app := idx.GetApp(appID); app != nil {
							appName = app.AppName
						}
					}
					e.mu.RUnlock()
					collector.AddWithWeight(EvidenceDNS, domain, 35, appID, appName)
				}
			} else {
				collector.Add(EvidenceDNS, domain, "", "", true)
			}
		}

		// 2. Fallback: check recent DNS QUERIES from this srcIP (even without response)
		queriedDomains := e.dnsCache.LookupBySrcIP(fm.SrcIP)
		e.mu.RLock()
		for _, domain := range queriedDomains {
			for _, sig := range e.signatures["domain"] {
				if matchWildcard(sig.MatcherValue, domain) {
					collector.AddWithWeight(EvidenceDNS, domain, 35, sig.AppID, sig.AppName)
				} else if isSubdomainMatch(sig.MatcherValue, domain) {
					collector.AddWithWeight(EvidenceDNS, domain, 30, sig.AppID, sig.AppName)
				}
			}
		}
		e.mu.RUnlock()
	}

	// 3. Also check the flow's own DNS query field
	if fm.DNSQuery != "" {
		e.mu.RLock()
		defer e.mu.RUnlock()
		for _, sig := range e.signatures["domain"] {
			if matchWildcard(sig.MatcherValue, fm.DNSQuery) {
				collector.AddWithWeight(EvidenceDNS, fm.DNSQuery, 35, sig.AppID, sig.AppName)
			} else if isSubdomainMatch(sig.MatcherValue, fm.DNSQuery) {
				collector.AddWithWeight(EvidenceDNS, fm.DNSQuery, 30, sig.AppID, sig.AppName)
			}
		}
	}
}

func (e *Engine) collectSNIEvidence(collector *EvidenceCollector, serverName string) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Check SNI signatures
	for _, sig := range e.signatures["sni"] {
		if matchWildcard(sig.MatcherValue, serverName) {
			collector.AddWithWeight(EvidenceSNI, serverName, 40, sig.AppID, sig.AppName)
		} else if isSubdomainMatch(sig.MatcherValue, serverName) {
			collector.AddWithWeight(EvidenceSNI, serverName, 35, sig.AppID, sig.AppName)
		}
	}
	// Also check domain signatures against SNI
	for _, sig := range e.signatures["domain"] {
		if matchWildcard(sig.MatcherValue, serverName) {
			collector.AddWithWeight(EvidenceSNI, serverName, 35, sig.AppID, sig.AppName)
		} else if isSubdomainMatch(sig.MatcherValue, serverName) {
			collector.AddWithWeight(EvidenceSNI, serverName, 30, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectHTTPEvidence(collector *EvidenceCollector, fm FlowMeta) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	host := fm.ServerName
	// HTTP Host exact match is very strong
	for _, sig := range e.signatures["domain"] {
		if matchWildcard(sig.MatcherValue, host) {
			collector.AddWithWeight(EvidenceHTTPHost, host, 45, sig.AppID, sig.AppName)
		} else if isSubdomainMatch(sig.MatcherValue, host) {
			collector.AddWithWeight(EvidenceHTTPHost, host, 40, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectURLEvidence(collector *EvidenceCollector, payload []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	str := string(payload)
	for _, sig := range e.signatures["url"] {
		if len(sig.MatcherValue) > 0 && len(str) >= len(sig.MatcherValue) {
			if idx := indexOfStr(str, sig.MatcherValue); idx >= 0 {
				collector.AddWithWeight(EvidenceURL, sig.MatcherValue, 45, sig.AppID, sig.AppName)
			}
		}
	}
}

func (e *Engine) collectL7Evidence(collector *EvidenceCollector, idx *FeatureIndex, payload []byte) {
	// FeatureIndex dict match
	if idx != nil {
		if appIDs := idx.LookupByPayload(payload); len(appIDs) > 0 {
			for _, appID := range appIDs {
				app := idx.GetApp(appID)
				appName := ""
				if app != nil {
					appName = app.AppName
				}
				collector.AddWithWeight(EvidenceL7Dict, fmt.Sprintf("dict:%d", len(payload)), 30, appID, appName)
			}
		}
	}

	// Fallback signature-based payload match
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, sig := range e.signatures["l7_payload"] {
		if containsBytes(payload, []byte(sig.MatcherValue)) {
			collector.AddWithWeight(EvidenceL7Dict, sig.MatcherValue, 25, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectPortEvidence(collector *EvidenceCollector, port uint16, proto string) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	portStr := fmt.Sprintf("%d", port)
	for _, sig := range e.signatures["port"] {
		if sig.MatcherValue == portStr {
			// Port evidence is weak — only for apps without higher-quality signatures
			if e.hasL7Sig[sig.AppID] {
				continue
			}
			collector.AddWithWeight(EvidencePort, portStr, 5, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectJA3Evidence(collector *EvidenceCollector, ja3 string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, sig := range e.signatures["ja3"] {
		if sig.MatcherValue == ja3 {
			collector.AddWithWeight(EvidenceJA3, ja3, 15, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectJA4Evidence(collector *EvidenceCollector, ja4 string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	// JA4 signatures use the same "ja3" bucket for now
	for _, sig := range e.signatures["ja3"] {
		if sig.MatcherValue == ja4 {
			collector.AddWithWeight(EvidenceJA4, ja4, 15, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectCertEvidence(collector *EvidenceCollector, fm FlowMeta) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Check cert signatures against SAN/CN fields
	certFields := []string{fm.CertSubject, fm.CertIssuer}
	for _, certField := range certFields {
		if certField == "" {
			continue
		}
		for _, sig := range e.signatures["cert"] {
			if strings.Contains(strings.ToLower(certField), strings.ToLower(sig.MatcherValue)) {
				collector.AddWithWeight(EvidenceCert, certField, 20, sig.AppID, sig.AppName)
			}
		}
		// Also check domain signatures against cert fields
		for _, sig := range e.signatures["domain"] {
			if strings.Contains(strings.ToLower(certField), strings.ToLower(sig.MatcherValue)) {
				collector.AddWithWeight(EvidenceCert, certField, 15, sig.AppID, sig.AppName)
			}
		}
	}
}

func (e *Engine) collectIPEvidence(collector *EvidenceCollector, dstIP string) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Check IP prefix signatures
	for _, sig := range e.signatures["ip"] {
		if strings.HasPrefix(dstIP, sig.MatcherValue) {
			collector.AddWithWeight(EvidenceIP, dstIP, 10, sig.AppID, sig.AppName)
		}
	}
}

func (e *Engine) collectFeatureIndexEvidence(collector *EvidenceCollector, idx *FeatureIndex, fm FlowMeta, pkt *PacketMeta) {
	// Use FeatureIndex as candidate generator — find all possible app IDs
	// and add them as OAF evidence (lower weight than direct evidence matches).

	// Host-based lookup
	host := fm.ServerName
	if host == "" {
		host = fm.DNSQuery
	}
	if host != "" {
		if appIDs := idx.LookupByHost(host); len(appIDs) > 0 {
			for _, appID := range appIDs {
				app := idx.GetApp(appID)
				appName := ""
				if app != nil {
					appName = app.AppName
				}
				// Determine evidence type based on source
				evType := EvidenceOAFRule
				if fm.ServerName != "" && strings.Contains(strings.ToLower(fm.ServerName), strings.ToLower(host)) {
					evType = EvidenceSNI
				}
				collector.AddWithWeight(evType, host, 15, appID, appName)
			}
		}
	}

	// Port-based lookup
	if appIDs := idx.LookupByPort(fm.Protocol, pkt.DstPort); len(appIDs) > 0 {
		for _, appID := range appIDs {
			app := idx.GetApp(appID)
			appName := ""
			if app != nil {
				appName = app.AppName
			}
			collector.AddWithWeight(EvidencePort, fmt.Sprintf("%d", pkt.DstPort), 5, appID, appName)
		}
	}

	// Payload-based lookup (already handled by collectL7Evidence)
}

// ─── Match Helpers ──────────────────────────────────────────────────────

func matchWildcard(pattern, target string) bool {
	if pattern == target {
		return true
	}
	if len(pattern) > 2 && pattern[0] == '*' && pattern[1] == '.' {
		suffix := pattern[1:]
		return len(target) >= len(suffix) && target[len(target)-len(suffix):] == suffix
	}
	if len(pattern) > 1 && pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		return len(target) >= len(prefix) && target[:len(prefix)] == prefix
	}
	return false
}

// isSubdomainMatch checks if target is a subdomain of the pattern's parent domain.
// e.g., pattern "*.qq.com" matches "a.b.qq.com" (using parent-domain fallback).
func isSubdomainMatch(pattern, target string) bool {
	// Strip wildcard prefix
	p := pattern
	if len(p) > 2 && p[0] == '*' && p[1] == '.' {
		p = p[2:]
	}
	dotSig := "." + p
	return len(target) > len(dotSig) && target[len(target)-len(dotSig):] == dotSig
}

// lastNLabels returns the position in s where the last n dot-separated labels begin.
func lastNLabels(s string, n int) int {
	if n <= 0 || len(s) == 0 {
		return -1
	}
	pos := len(s)
	for i := 0; i < n; i++ {
		for pos > 0 && s[pos-1] != '.' {
			pos--
		}
		if pos == 0 {
			if i+1 == n {
				return 0
			}
			return -1
		}
		pos-- // skip the dot
		if i+1 == n && pos > 0 {
			return pos + 1
		}
	}
	return pos + 1
}

func indexOfStr(s, sub string) int {
	if len(sub) == 0 || len(sub) > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func containsBytes(data, sub []byte) bool {
	if len(sub) == 0 {
		return false
	}
	return bytes.Contains(data, sub)
}

// ─── Utility ────────────────────────────────────────────────────────────

func netIPFrom16Str(ip [16]byte) string {
	// Check if it's an IPv4-mapped IPv6 address
	isV4 := ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
		ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
		ip[8] == 0 && ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff

	if isV4 {
		return fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
	}
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
		ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
		ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15])
}

func macToHexStr(mac [6]byte) string {
	if mac == [6]byte{} {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

func protoNumToStr(proto uint8) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	default:
		return fmt.Sprintf("ip/%d", proto)
	}
}

// ─── Legacy helper ──────────────────────────────────────────────────────

// matchDomain performs wildcard/subdomain matching for backward compatibility.
func matchDomain(sigs []*AppSignature, target string) *AppResult {
	var best *AppResult
	for _, sig := range sigs {
		if matchWildcard(sig.MatcherValue, target) {
			r := &AppResult{AppID: sig.AppID, AppName: sig.AppName, Category: sig.Category, RiskLevel: sig.RiskLevel, Confidence: 90}
			if best == nil || sig.Priority > best.Confidence {
				best = r
			}
		}
		if dotSig := "." + sig.MatcherValue; len(target) > len(dotSig) && target[len(target)-len(dotSig):] == dotSig {
			r := &AppResult{AppID: sig.AppID, AppName: sig.AppName, Category: sig.Category, RiskLevel: sig.RiskLevel, Confidence: 85}
			if best == nil || sig.Priority > best.Confidence {
				best = r
			}
		}
	}
	if best != nil {
		return best
	}

	parentIdx := lastNLabels(target, 2)
	if parentIdx > 0 {
		parentSuffix := target[parentIdx:]
		for _, sig := range sigs {
			sigParent := lastNLabels(sig.MatcherValue, 2)
			if sigParent >= 0 && sig.MatcherValue[sigParent:] == parentSuffix {
				return &AppResult{AppID: sig.AppID, AppName: sig.AppName, Category: sig.Category, RiskLevel: sig.RiskLevel, Confidence: 60}
			}
		}
	}
	return nil
}
