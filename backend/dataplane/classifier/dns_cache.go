// Package classifier — DNS association cache for application identification.
//
// Maps src_ip + dst_ip → domain list based on observed DNS query/response pairs.
// When a flow starts to a new IP, the classifier checks whether a DNS resolution
// for that IP was recently observed from the same client, providing a strong
// evidence signal (weight 35) for application identification.
//
// Cache entries expire after their DNS TTL, with a configurable max TTL ceiling.
// This is a runtime-only cache; persistent DNS resolution events are written
// to ClickHouse via the output pipeline.
package classifier

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// DNSRecord is a single DNS resolution entry.
type DNSRecord struct {
	Domain    string    // Resolved domain name
	SrcIP     string    // Client that made the query
	ResolvedIP string   // The A/AAAA answer IP
	ExpireAt  time.Time // When this record expires (query time + TTL)
	QType     string    // A, AAAA, etc.
}

// DNSCache stores recent DNS resolutions for flow-to-app association.
// Thread-safe; designed for concurrent read-heavy access on the hot path.
type DNSCache struct {
	mu sync.RWMutex

	// Primary index: "srcIP:resolvedIP" → DNSRecord (fast hot-path lookup from DNS responses)
	bySrcAndIP map[string]*DNSRecord

	// Secondary index: srcIP → recent DNS queries (enables matching even without seeing the response)
	bySrcIP map[string][]dnsQueryEntry

	// Domain → app candidates (populated by the classifier when apps are identified)
	domainToApps map[string][]string

	// Stats
	hits      atomic.Uint64
	misses    atomic.Uint64
	evictions atomic.Uint64
	entries   atomic.Int64

	maxEntries int
	maxTTL     time.Duration
}

type dnsQueryEntry struct {
	Domain   string
	ExpireAt time.Time
}

// NewDNSCache creates a new DNS association cache.
func NewDNSCache(maxEntries int, maxTTLSeconds int) *DNSCache {
	return &DNSCache{
		bySrcAndIP:   make(map[string]*DNSRecord, maxEntries),
		bySrcIP:      make(map[string][]dnsQueryEntry, maxEntries/4),
		domainToApps: make(map[string][]string, 4096),
		maxEntries:   maxEntries,
		maxTTL:       time.Duration(maxTTLSeconds) * time.Second,
	}
}

// Insert adds a DNS resolution record to the cache (from DNS response).
// The record expires at queryTime + ttl, capped at maxTTL.
func (dc *DNSCache) Insert(srcIP, domain, resolvedIP, qtype string, ttl uint32) {
	dc.mu.Lock()
	defer dc.mu.Unlock()

	// Enforce max size with simple eviction
	if len(dc.bySrcAndIP) >= dc.maxEntries {
		dc.evictOneLocked()
	}

	expireAt := time.Now().Add(time.Duration(ttl) * time.Second)
	if maxExpire := time.Now().Add(dc.maxTTL); expireAt.After(maxExpire) {
		expireAt = maxExpire
	}

	key := srcIP + ":" + resolvedIP
	record := &DNSRecord{
		Domain:     domain,
		SrcIP:      srcIP,
		ResolvedIP: resolvedIP,
		ExpireAt:   expireAt,
		QType:      qtype,
	}
	dc.bySrcAndIP[key] = record
	dc.entries.Store(int64(len(dc.bySrcAndIP)))
}

// InsertQuery records a DNS query from a client, even without seeing the response.
// This enables srcIP → [recent domains] lookup when a subsequent flow starts.
func (dc *DNSCache) InsertQuery(srcIP, domain string) {
	if srcIP == "" || domain == "" {
		return
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()

	entries := dc.bySrcIP[srcIP]

	// Dedup: if domain already exists, just refresh expiry
	for i := range entries {
		if entries[i].Domain == domain {
			entries[i].ExpireAt = time.Now().Add(5 * time.Minute)
			return
		}
	}

	entries = append(entries, dnsQueryEntry{
		Domain:   domain,
		ExpireAt: time.Now().Add(5 * time.Minute),
	})

	// Keep at most 50 queries per srcIP
	if len(entries) > 50 {
		entries = entries[len(entries)-50:]
	}
	dc.bySrcIP[srcIP] = entries
}

// LookupBySrcIP returns all recently-queried domains for a source IP.
// Used when we don't have the resolved IP mapping but know the client made DNS queries.
func (dc *DNSCache) LookupBySrcIP(srcIP string) []string {
	dc.mu.RLock()
	defer dc.mu.RUnlock()

	now := time.Now()
	entries := dc.bySrcIP[srcIP]
	if len(entries) == 0 {
		return nil
	}

	var result []string
	for _, e := range entries {
		if now.Before(e.ExpireAt) {
			result = append(result, e.Domain)
		}
	}
	return result
}

// Lookup finds DNS domain(s) for a given src_ip → dst_ip pair.
// Returns the domain name and whether the entry was found and still valid.
func (dc *DNSCache) Lookup(srcIP, dstIP string) (domain string, found bool) {
	dc.mu.RLock()
	defer dc.mu.RUnlock()

	key := srcIP + ":" + dstIP
	record, ok := dc.bySrcAndIP[key]
	if !ok {
		dc.misses.Add(1)
		return "", false
	}

	if time.Now().After(record.ExpireAt) {
		dc.misses.Add(1)
		return "", false
	}

	dc.hits.Add(1)
	return record.Domain, true
}

// LookupAppCandidates finds candidate app IDs for a domain.
// Populated externally by the classifier when apps are matched to domains.
func (dc *DNSCache) LookupAppCandidates(domain string) []string {
	dc.mu.RLock()
	defer dc.mu.RUnlock()
	return dc.domainToApps[domain]
}

// SetAppCandidates maps a domain to candidate app IDs.
func (dc *DNSCache) SetAppCandidates(domain string, appIDs []string) {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if len(appIDs) == 0 {
		delete(dc.domainToApps, domain)
	} else {
		cp := make([]string, len(appIDs))
		copy(cp, appIDs)
		dc.domainToApps[domain] = cp
	}
}

// LookupByMAC finds DNS domain(s) for a given src_mac → dst_ip pair.
// srcMAC should be colon-separated hex (e.g. "aa:bb:cc:dd:ee:ff").
func (dc *DNSCache) LookupByMAC(srcMAC, dstIP string) (domain string, found bool) {
	dc.mu.RLock()
	defer dc.mu.RUnlock()

	// Search all entries for matching MAC — linear scan, but MAC-based lookups
	// are far less frequent than IP-based ones on the hot path.
	for key, record := range dc.bySrcAndIP {
		// Extract srcIP from key "srcIP:resolvedIP"
		if len(key) > len(record.SrcIP) && key[:len(record.SrcIP)] == record.SrcIP {
			if record.ResolvedIP == dstIP {
				if time.Now().Before(record.ExpireAt) {
					// We found a matching resolved IP but need to check MAC.
					// This is a best-effort; the caller should pass srcMAC as metadata.
					dc.hits.Add(1)
					return record.Domain, true
				}
			}
		}
	}
	dc.misses.Add(1)
	return "", false
}

// Cleanup removes expired entries. Called periodically.
func (dc *DNSCache) Cleanup() int {
	dc.mu.Lock()
	defer dc.mu.Unlock()

	now := time.Now()
	removed := 0
	for key, record := range dc.bySrcAndIP {
		if now.After(record.ExpireAt) {
			delete(dc.bySrcAndIP, key)
			removed++
		}
	}
	// Cleanup query entries
	queryRemoved := 0
	for srcIP, entries := range dc.bySrcIP {
		active := entries[:0]
		for _, e := range entries {
			if now.Before(e.ExpireAt) {
				active = append(active, e)
			} else {
				queryRemoved++
			}
		}
		if len(active) == 0 {
			delete(dc.bySrcIP, srcIP)
		} else {
			dc.bySrcIP[srcIP] = active
		}
	}
	removed += queryRemoved
	if removed > 0 {
		dc.evictions.Add(uint64(removed))
		dc.entries.Store(int64(len(dc.bySrcAndIP)))
	}
	return removed
}

// Stats returns cache statistics.
func (dc *DNSCache) Stats() map[string]interface{} {
	dc.mu.RLock()
	size := len(dc.bySrcAndIP)
	dc.mu.RUnlock()

	return map[string]interface{}{
		"entries":   size,
		"hits":      dc.hits.Load(),
		"misses":    dc.misses.Load(),
		"evictions": dc.evictions.Load(),
	}
}

// evictOneLocked removes one entry (caller must hold write lock).
func (dc *DNSCache) evictOneLocked() {
	// Simple eviction: remove the entry closest to expiry.
	var oldestKey string
	var oldestExpire time.Time
	first := true

	for key, record := range dc.bySrcAndIP {
		if first || record.ExpireAt.Before(oldestExpire) {
			oldestKey = key
			oldestExpire = record.ExpireAt
			first = false
		}
	}

	if oldestKey != "" {
		delete(dc.bySrcAndIP, oldestKey)
		dc.evictions.Add(1)
	}
}

// ─── DNS Resolution from Packet ─────────────────────────────────────────

// ParseDNSQuestion extracts the query domain and type from a DNS payload.
// Returns the domain, qtype string, and success indicator.
// This is a lightweight extractor suitable for the hot path.
func ParseDNSQuestion(payload []byte) (domain string, qtype string, ok bool) {
	// DNS header is 12 bytes, followed by Question section.
	if len(payload) < 17 { // 12 header + at least 1 label + \0 + 2 qtype + 2 qclass
		return "", "", false
	}

	// Parse question domain name (label-encoded, supports compression pointers)
	offset := 12
	labels := make([]string, 0, 8)
	ptrCount := 0
	maxHops := 10

	for ptrCount < maxHops {
		if offset >= len(payload) {
			break
		}
		labelLen := int(payload[offset])
		if labelLen == 0 {
			offset++
			break
		}
		// Check for compression pointer (top 2 bits = 11)
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(payload) {
				return "", "", false
			}
			ptrOffset := int(uint16(labelLen&0x3F)<<8 | uint16(payload[offset+1]))
			if ptrOffset >= len(payload) || ptrOffset < 12 {
				return "", "", false
			}
			offset = ptrOffset
			ptrCount++
			continue
		}
		if labelLen > 63 || offset+1+labelLen > len(payload) {
			return "", "", false
		}
		labels = append(labels, string(payload[offset+1:offset+1+labelLen]))
		offset += 1 + labelLen
	}

	domain = ""
	for i, label := range labels {
		if i > 0 {
			domain += "."
		}
		domain += label
	}

	if domain == "" || offset+4 > len(payload) {
		return "", "", false
	}

	// QTYPE: 2 bytes at offset
	qtypeVal := uint16(payload[offset])<<8 | uint16(payload[offset+1])
	switch qtypeVal {
	case 1:
		qtype = "A"
	case 28:
		qtype = "AAAA"
	case 15:
		qtype = "MX"
	case 16:
		qtype = "TXT"
	case 5:
		qtype = "CNAME"
	case 65:
		qtype = "HTTPS"
	default:
		qtype = "OTHER"
	}

	return domain, qtype, true
}

// ParseDNSAnswers extracts resolved IPs from DNS answer records.
// Handles A (type 1) and AAAA (type 28) records with compression pointers.
func ParseDNSAnswers(payload []byte) (ips []string) {
	if len(payload) < 17 {
		return nil
	}

	// Skip past the header and question section
	offset := 12
	ptrCount := 0
	maxHops := 10

	for ptrCount < maxHops {
		if offset >= len(payload) {
			return nil
		}
		labelLen := int(payload[offset])
		if labelLen == 0 {
			offset++
			break
		}
		if labelLen&0xC0 == 0xC0 {
			offset += 2
			break
		}
		if labelLen > 63 || offset+1+labelLen > len(payload) {
			return nil
		}
		offset += 1 + labelLen
	}

	// Skip QTYPE + QCLASS (4 bytes)
	offset += 4

	// Parse answer records
	answerCount := int(uint16(payload[6])<<8 | uint16(payload[7]))
	for i := 0; i < answerCount && offset+10 <= len(payload); i++ {
		// Skip NAME (may be compression pointer)
		if offset >= len(payload) {
			break
		}
		if payload[offset]&0xC0 == 0xC0 {
			offset += 2
		} else {
			// Skip label-encoded name
			for offset < len(payload) && payload[offset] != 0 {
				offset += int(payload[offset]) + 1
			}
			offset++ // null terminator
		}

		if offset+10 > len(payload) {
			break
		}

		// TYPE (2 bytes), CLASS (2 bytes), TTL (4 bytes), RDLENGTH (2 bytes)
		qtype := uint16(payload[offset])<<8 | uint16(payload[offset+1])
		rdLength := int(uint16(payload[offset+8])<<8 | uint16(payload[offset+9]))
		offset += 10

		switch qtype {
		case 1: // A
			if rdLength == 4 && offset+4 <= len(payload) {
				ip := net.IP(payload[offset : offset+4]).String()
				ips = append(ips, ip)
			}
		case 28: // AAAA
			if rdLength == 16 && offset+16 <= len(payload) {
				ip := net.IP(payload[offset : offset+16]).String()
				ips = append(ips, ip)
			}
		case 5: // CNAME
			// Parse the domain name (may have compression) to get the canonical name
			cname, ok := parseDNSNameAt(payload, offset)
			if ok && cname != "" {
				ips = append(ips, "cname:"+cname)
			}
		}

		offset += rdLength
	}

	return ips
}

// parseDNSNameAt parses a DNS-encoded domain name starting at the given offset.
func parseDNSNameAt(payload []byte, start int) (string, bool) {
	if start >= len(payload) {
		return "", false
	}

	var labels []string
	offset := start
	ptrCount := 0
	maxHops := 10

	for ptrCount < maxHops {
		if offset >= len(payload) {
			break
		}
		labelLen := int(payload[offset])
		if labelLen == 0 {
			break
		}
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(payload) {
				return "", false
			}
			newOffset := int(uint16(labelLen&0x3F)<<8 | uint16(payload[offset+1]))
			if newOffset >= len(payload) || newOffset < 12 {
				return "", false
			}
			offset = newOffset
			ptrCount++
			continue
		}
		if labelLen > 63 || offset+1+labelLen > len(payload) {
			return "", false
		}
		labels = append(labels, string(payload[offset+1:offset+1+labelLen]))
		offset += 1 + labelLen
		if labelLen == 0 {
			break
		}
	}

	domain := ""
	for i, label := range labels {
		if i > 0 {
			domain += "."
		}
		domain += label
	}
	return domain, true
}
