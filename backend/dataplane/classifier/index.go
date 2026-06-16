// Package classifier builds and manages the in-memory fast-match index
// for application identification. It loads signatures from the OAF parser
// and builds optimized lookup structures for hot-path matching.
package classifier

import (
	"strings"
	"sync"

	"github.com/sentinel-gateway/dataplane/classifier/oaf"
)

// FeatureIndex is an optimized in-memory index for fast application matching.
// It pre-builds lookup structures from OAF signatures for hot-path use.
type FeatureIndex struct {
	mu sync.RWMutex

	// Domain index: lowercased domain substring → matching app IDs
	// Uses a simple map; for production at scale, use a trie/radix tree
	domainIndex map[string][]string

	// Port index: "tcp/443" or "udp/53" → app IDs
	portIndex map[string][]string

	// L7 dict index: for byte-offset matching (optimized for small dicts)
	// For now, stores apps with dict rules for linear scan on match
	dictApps []dictAppEntry

	// All apps by ID
	apps map[string]*oaf.AppSignature

	// App ID → primary matcher type (for fast path)
	primaryType map[string]string

	version string
}

type dictAppEntry struct {
	AppID string
	Rules []*oaf.MatchRule
}

// NewFeatureIndex creates an empty feature index.
func NewFeatureIndex() *FeatureIndex {
	return &FeatureIndex{
		domainIndex: make(map[string][]string),
		portIndex:   make(map[string][]string),
		apps:        make(map[string]*oaf.AppSignature),
		primaryType: make(map[string]string),
	}
}

// LoadOAF populates the index from a parsed OAF library.
func (fi *FeatureIndex) LoadOAF(lib *oaf.Library) {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	fi.domainIndex = make(map[string][]string, len(lib.AppByHost))
	fi.portIndex = make(map[string][]string)
	fi.dictApps = nil
	fi.apps = make(map[string]*oaf.AppSignature, len(lib.Apps))
	fi.primaryType = make(map[string]string, len(lib.Apps))
	fi.version = lib.Version

	for _, app := range lib.Apps {
		fi.apps[app.AppID] = app

		for _, rule := range app.Rules {
			// Domain index
			if rule.Host != "" && !rule.HostNegate {
				hostLower := strings.ToLower(rule.Host)
				fi.domainIndex[hostLower] = append(fi.domainIndex[hostLower], app.AppID)
			}

			// Port index
			if rule.DstPort != "" {
				protoKey := rule.Proto
				if protoKey == "" {
					protoKey = "tcp" // Default to TCP if not specified
				}
				portKey := protoKey + "/" + rule.DstPort
				fi.portIndex[portKey] = append(fi.portIndex[portKey], app.AppID)
			}

			// Dict apps
			if len(rule.Dict) > 0 {
				found := false
				for i, entry := range fi.dictApps {
					if entry.AppID == app.AppID {
						fi.dictApps[i].Rules = append(fi.dictApps[i].Rules, rule)
						found = true
						break
					}
				}
				if !found {
					fi.dictApps = append(fi.dictApps, dictAppEntry{
						AppID: app.AppID,
						Rules: []*oaf.MatchRule{rule},
					})
				}
			}

			// Track primary matcher type
			if _, exists := fi.primaryType[app.AppID]; !exists {
				fi.primaryType[app.AppID] = rule.PrimaryMatcherType()
			}
		}
	}
}

// LookupByHost finds matching apps for a given hostname (SNI/DNS/HTTP Host).
// Returns a deduplicated list of matching app IDs.
func (fi *FeatureIndex) LookupByHost(host string) []string {
	fi.mu.RLock()
	defer fi.mu.RUnlock()

	hostLower := strings.ToLower(host)
	seen := make(map[string]bool)
	var results []string

	// Fast path: try direct host match first
	for _, appID := range fi.domainIndex[hostLower] {
		if !seen[appID] {
			seen[appID] = true
			results = append(results, appID)
		}
	}

	// Substring matching: check all domain patterns against the host
	for pattern, appIDs := range fi.domainIndex {
		if strings.Contains(hostLower, pattern) {
			for _, appID := range appIDs {
				if !seen[appID] {
					seen[appID] = true
					results = append(results, appID)
				}
			}
		}
	}

	return results
}

// LookupByPort finds matching apps for a given proto+port combination.
func (fi *FeatureIndex) LookupByPort(proto string, port uint16) []string {
	fi.mu.RLock()
	defer fi.mu.RUnlock()

	// Try exact port first
	key := proto + "/" + uint16ToStr(port)
	results := fi.portIndex[key]

	// TODO: port range matching (e.g., "6000-9000")
	// For 10Gbps performance, pre-compute port→app mappings including ranges

	return results
}

// LookupByPayload checks L7 payload (dict + search) against indexed rules.
func (fi *FeatureIndex) LookupByPayload(payload []byte) []string {
	fi.mu.RLock()
	defer fi.mu.RUnlock()

	var results []string
	seen := make(map[string]bool)

	for _, entry := range fi.dictApps {
		for _, rule := range entry.Rules {
			if ruleMatchPayload(rule, payload) {
				if !seen[entry.AppID] {
					seen[entry.AppID] = true
					results = append(results, entry.AppID)
				}
				break // One rule match is enough for this app
			}
		}
	}

	return results
}

func ruleMatchPayload(rule *oaf.MatchRule, payload []byte) bool {
	// Dict byte-offset check
	for _, pair := range rule.Dict {
		if pair.Offset >= len(payload) || payload[pair.Offset] != pair.Value {
			return false
		}
	}
	// Search string check
	if rule.Search != "" {
		return strings.Contains(string(payload), rule.Search)
	}
	return len(rule.Dict) > 0 || rule.Search != ""
}

// GetApp returns the full app signature by ID.
func (fi *FeatureIndex) GetApp(appID string) *oaf.AppSignature {
	fi.mu.RLock()
	defer fi.mu.RUnlock()
	return fi.apps[appID]
}

// Stats returns index statistics.
func (fi *FeatureIndex) Stats() map[string]interface{} {
	fi.mu.RLock()
	defer fi.mu.RUnlock()

	return map[string]interface{}{
		"version":      fi.version,
		"total_apps":   len(fi.apps),
		"domain_keys":  len(fi.domainIndex),
		"port_keys":    len(fi.portIndex),
		"dict_apps":    len(fi.dictApps),
	}
}

func uint16ToStr(v uint16) string {
	if v == 0 {
		return "0"
	}
	digits := make([]byte, 0, 5)
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}
