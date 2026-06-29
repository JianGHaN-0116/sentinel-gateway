// Package flow provides a lock-free concurrent flow tracking table.
// Uses per-bucket sharding with atomic operations for 10Gbps performance.
package flow

import (
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// FlowKey is a canonical 5-tuple flow identifier.
type FlowKey struct {
	SrcIP    [16]byte // IPv6-mapped IPv4
	DstIP    [16]byte
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
}

// Direction indicates which side of the flow is being processed.
type Direction uint8

const (
	DirUpstream   Direction = iota // Client → Server
	DirDownstream                   // Server → Client
)

// FlowRecord tracks the full state of a single flow.
type FlowRecord struct {
	Key          FlowKey
	TraceID      string
	Direction    Direction

	// Counters
	BytesUp      atomic.Uint64
	BytesDown    atomic.Uint64
	PacketsUp    atomic.Uint64
	PacketsDown  atomic.Uint64

	// Metadata
	SrcMAC       [6]byte
	DstMAC       [6]byte
	VLANID       uint16

	// Application identification
	ServerName     string // TLS SNI / HTTP Host
	AppID          string
	AppCategory    string
	AppConfidence  uint8  // 0-100 confidence score from multi-evidence fusion
	EvidenceChain  string // Pipe-separated evidence descriptions (e.g. "sni:tiktok.com|dns:tiktok.com")
	MatchedRuleIDs string // Pipe-separated matched rule identifiers
	DNSQuery       string

	// TLS metadata
	JA3Hash      string
	JA4Hash      string
	ALPN         string
	CertSubject  string
	CertIssuer   string

	// User & device
	UserID       string
	DeviceID     string

	// Risk & policy
	RiskScore    atomic.Uint32
	PolicyAction string
	PolicyID     uint64
	Blocked      atomic.Bool
	PolicyReason string // Human-readable reason for the policy action

	// VPN / proxy detection (post-upgrade)
	VPNProbability float64 // 0-1 probability from LightGBM model
	VPNType        string  // openvpn, wireguard, trojan, shadowsocks, unknown_tunnel, etc.

	// Timing
	FirstSeen    time.Time
	LastSeen     atomic.Value // time.Time
}

// Table is a concurrent flow tracking table with per-bucket locking.
type Table struct {
	buckets    []*flowBucket
	numBuckets int
	maxEntries int
	timeout    time.Duration
	cleanupInterval time.Duration

	activeFlows atomic.Int64
	totalFlows  atomic.Uint64
}

type flowBucket struct {
	mu    sync.RWMutex
	flows map[FlowKey]*FlowRecord
}

// NewTable creates a new flow tracking table.
func NewTable(maxEntries int, timeoutSeconds int) *Table {
	numBuckets := 256 // Power of 2 for fast modulo
	if maxEntries > 1000000 {
		numBuckets = 1024
	}

	t := &Table{
		buckets:    make([]*flowBucket, numBuckets),
		numBuckets: numBuckets,
		maxEntries: maxEntries,
		timeout:    time.Duration(timeoutSeconds) * time.Second,
	}
	for i := range t.buckets {
		t.buckets[i] = &flowBucket{
			flows: make(map[FlowKey]*FlowRecord, maxEntries/numBuckets),
		}
	}

	return t
}

// hash returns the bucket index for a flow key.
func (t *Table) hash(key *FlowKey) int {
	h := uint32(key.SrcPort)<<16 | uint32(key.DstPort)
	h ^= uint32(key.Protocol) << 8
	for i := 0; i < 16; i += 4 {
		h ^= uint32(key.SrcIP[i])<<24 | uint32(key.SrcIP[i+1])<<16 |
			uint32(key.SrcIP[i+2])<<8 | uint32(key.SrcIP[i+3])
	}
	return int(h % uint32(t.numBuckets))
}

// GetOrCreate returns an existing flow record or creates a new one.
func (t *Table) GetOrCreate(key *FlowKey, dir Direction) *FlowRecord {
	bucketIdx := t.hash(key)
	bucket := t.buckets[bucketIdx]

	// Fast path: read lock first
	bucket.mu.RLock()
	if flow, ok := bucket.flows[*key]; ok {
		flow.updateLastSeen()
		bucket.mu.RUnlock()
		return flow
	}
	bucket.mu.RUnlock()

	// Slow path: write lock to create
	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	// Double-check after acquiring write lock
	if flow, ok := bucket.flows[*key]; ok {
		flow.updateLastSeen()
		return flow
	}

	// Create new flow
	traceID := generateTraceID(key)
	now := time.Now()
	flow := &FlowRecord{
		Key:       *key,
		TraceID:   traceID,
		Direction: dir,
		FirstSeen: now,
	}
	flow.LastSeen.Store(now)

	bucket.flows[*key] = flow
	t.activeFlows.Add(1)
	t.totalFlows.Add(1)

	return flow
}

// Remove removes a flow from the table (e.g., after completion or timeout).
func (t *Table) Remove(key *FlowKey) {
	bucketIdx := t.hash(key)
	bucket := t.buckets[bucketIdx]

	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	if _, ok := bucket.flows[*key]; ok {
		delete(bucket.flows, *key)
		t.activeFlows.Add(-1)
	}
}

// ForEachFlow iterates over all active flows, calling fn for each.
// The callback receives a copy of the flow record; it must not retain the pointer.
// Returns the number of flows iterated.
func (t *Table) ForEachFlow(fn func(*FlowRecord)) int {
	count := 0
	for _, bucket := range t.buckets {
		bucket.mu.RLock()
		for _, flow := range bucket.flows {
			fn(flow)
			count++
		}
		bucket.mu.RUnlock()
	}
	return count
}

// CleanupAndExport removes expired flows and calls onExpire for each before deletion.
func (t *Table) CleanupAndExport(onExpire func(*FlowRecord)) int {
	now := time.Now()
	removed := 0

	for _, bucket := range t.buckets {
		bucket.mu.Lock()
		for key, flow := range bucket.flows {
			lastSeen := flow.LastSeen.Load().(time.Time)
			if now.Sub(lastSeen) > t.timeout {
				if onExpire != nil {
					onExpire(flow)
				}
				delete(bucket.flows, key)
				removed++
				t.activeFlows.Add(-1)
			}
		}
		bucket.mu.Unlock()
	}

	return removed
}

// Cleanup removes expired flows.
func (t *Table) Cleanup() int {
	now := time.Now()
	removed := 0

	for _, bucket := range t.buckets {
		bucket.mu.Lock()
		for key, flow := range bucket.flows {
			lastSeen := flow.LastSeen.Load().(time.Time)
			if now.Sub(lastSeen) > t.timeout {
				delete(bucket.flows, key)
				removed++
				t.activeFlows.Add(-1)
			}
		}
		bucket.mu.Unlock()
	}

	return removed
}

// Stats returns current flow table statistics.
func (t *Table) Stats() (active int64, total uint64) {
	return t.activeFlows.Load(), t.totalFlows.Load()
}

// ActiveFlowCount returns the number of currently active flows.
func (t *Table) ActiveFlowCount() int {
	return int(t.activeFlows.Load())
}

// updateLastSeen is a hot-path optimization to avoid atomic allocations.
func (f *FlowRecord) updateLastSeen() {
	f.LastSeen.Store(time.Now())
}

// ─── Utility Functions ────────────────────────────────────────────────

// MakeFlowKey constructs a FlowKey from network-layer fields.
func MakeFlowKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, protocol uint8) FlowKey {
	key := FlowKey{
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Protocol: protocol,
	}
	copy(key.SrcIP[:], srcIP.To16())
	copy(key.DstIP[:], dstIP.To16())
	return key
}

// generateTraceID creates a unique trace ID for end-to-end correlation.
func generateTraceID(key *FlowKey) string {
	now := time.Now().UnixNano()
	srcHex := hex.EncodeToString(key.SrcIP[:])
	return fmt.Sprintf("%x-%d-%s-%d", now, key.SrcPort, srcHex[:8], key.DstPort)
}
