// Package engine provides the main packet processing pipeline.
// This is the hot path — all operations must be lock-free and allocation-minimal.
//
// Post-upgrade: the pipeline now feeds DNS resolution events into the
// classifier's DNS association cache, passes full flow metadata for
// multi-evidence fusion, and supports confidence-aware policy evaluation.
package engine

import (
	"fmt"
	"net"

	"github.com/sentinel-gateway/dataplane/classifier"
	"github.com/sentinel-gateway/dataplane/dlp"
	"github.com/sentinel-gateway/dataplane/flow"
	"github.com/sentinel-gateway/dataplane/output"
	"github.com/sentinel-gateway/dataplane/policy"
	"github.com/sentinel-gateway/dataplane/risk"
)

// ProcessFunc is the callback signature for packet capture engines.
// Returns the action to take: "allow", "block", "rate_limit", "alert", etc.
type ProcessFunc func(packet *PacketInfo) string

// PacketInfo contains all parsed packet metadata for the pipeline.
type PacketInfo struct {
	// L2
	SrcMAC [6]byte
	DstMAC [6]byte
	VLANID uint16
	EtherType uint16

	// L3
	SrcIP    [16]byte
	DstIP    [16]byte
	IPProto  uint8

	// L4
	SrcPort uint16
	DstPort uint16
	TCPFlags uint8

	// L7 metadata (lazily populated)
	Payload    []byte
	PayloadLen int
	SNI        string
	HTTPHost   string
	HTTPURI    string
	HTTPMethod string
	DNSQuery   string
	DNSType    string

	// Size
	TotalLen uint32
}

// Pipeline orchestrates the full packet processing chain.
type Pipeline struct {
	flowTable      *flow.Table
	classifier     *classifier.Engine
	policyEngine   *policy.Engine
	dlpDetector    *dlp.Detector
	riskScorer     *risk.Scorer
	output         *output.Pipeline
	deploymentMode string // mirror, bridge, router

	// Post-upgrade: DNS cache feeding (shared with classifier)
	dnsCache *classifier.DNSCache
}

// PipelineConfig bundles all dependencies.
type PipelineConfig struct {
	FlowTable      *flow.Table
	Classifier     *classifier.Engine
	PolicyEngine   *policy.Engine
	DLPDetector    *dlp.Detector
	RiskScorer     *risk.Scorer
	Output         *output.Pipeline
	DeploymentMode string // mirror, bridge, router
}

// NewPipeline creates the main processing pipeline.
func NewPipeline(cfg PipelineConfig) *Pipeline {
	return &Pipeline{
		flowTable:      cfg.FlowTable,
		classifier:     cfg.Classifier,
		policyEngine:   cfg.PolicyEngine,
		dlpDetector:    cfg.DLPDetector,
		riskScorer:     cfg.RiskScorer,
		output:         cfg.Output,
		deploymentMode: cfg.DeploymentMode,
		dnsCache:       cfg.Classifier.DNSCache(),
	}
}

// SetDeploymentMode updates the deployment mode at runtime (called after PostgreSQL config load).
func (p *Pipeline) SetDeploymentMode(mode string) {
	p.deploymentMode = mode
}

// Process handles a single packet through the full pipeline.
// This is the HOT PATH — must be fast, no allocations on the fast path.
//
// Post-upgrade changes:
//   - DNS query/response packets feed the DNS association cache
//   - Classification uses multi-evidence fusion (evidence collection + scoring)
//   - Policy evaluation considers app confidence level
//   - Evidence chain is written to the flow record for audit
func (p *Pipeline) Process(pkt *PacketInfo) string {
	// 1. Build flow key and lookup/create flow record
	flowKey := flow.MakeFlowKey(
		netIPFrom16(pkt.SrcIP),
		netIPFrom16(pkt.DstIP),
		pkt.SrcPort, pkt.DstPort, pkt.IPProto,
	)

	// Determine direction: upstream (to WAN) or downstream (from WAN)
	dir := flow.DirDownstream
	if pkt.SrcPort > pkt.DstPort || pkt.IPProto == 6 && pkt.TCPFlags&0x02 != 0 {
		dir = flow.DirUpstream
	}

	// In bridge/router mode, only process upstream (LAN→WAN) traffic.
	// Mirror mode processes all packets on the mirror interface.
	if p.deploymentMode != "mirror" && dir == flow.DirDownstream {
		return "skip"
	}

	record := p.flowTable.GetOrCreate(&flowKey, dir)

	// Store MAC and set device_id from source MAC (only on first packet of the flow)
	if record.SrcMAC == [6]byte{} {
		record.SrcMAC = pkt.SrcMAC
		record.DstMAC = pkt.DstMAC
		record.DeviceID = macToHex(pkt.SrcMAC)
	}

	// 2. Update byte/packet counters
	if dir == flow.DirUpstream {
		record.BytesUp.Add(uint64(pkt.TotalLen))
		record.PacketsUp.Add(1)
	} else {
		record.BytesDown.Add(uint64(pkt.TotalLen))
		record.PacketsDown.Add(1)
	}

	// 3. DNS cache feeding: capture DNS responses to build srcIP→dstIP→domain mapping
	if pkt.DNSQuery != "" && pkt.DNSType != "" {
		p.feedDNSCache(record, pkt)
	}

	// 4. Classify on first packet; retry if result was "unknown" (insufficient evidence).
	//    Post-upgrade: classification now uses multi-evidence fusion internally.
	if record.AppID == "" || record.AppID == "unknown" {
		if pkt.PayloadLen > 0 {
			p.extractL7Metadata(pkt, record)
		}
		p.classifier.Classify(record, &classifier.PacketMeta{
			DstPort:    pkt.DstPort,
			Payload:    pkt.Payload,
			PayloadLen: pkt.PayloadLen,
		})
	}

	// 5. Policy evaluation — now confidence-aware
	action := p.policyEngine.Evaluate(record)

	// 6. DLP scanning (only on upstream data with payload)
	if action == "allow" && dir == flow.DirUpstream && pkt.PayloadLen > 0 {
		if dlpHit := p.dlpDetector.Scan(record, pkt.Payload); dlpHit != nil {
			action = dlpHit.Action
			p.output.PushDLPEvent(dlpHit)
		}
	}

	// 7. Risk scoring
	riskScore := p.riskScorer.Calculate(record, &risk.PacketInfo{
		DstPort:    pkt.DstPort,
		Payload:    pkt.Payload,
		PayloadLen: pkt.PayloadLen,
	})
	record.RiskScore.Store(uint32(riskScore))

	// If risk is very high, override action
	if riskScore >= 81 && action == "allow" {
		action = "alert"
	}

	// Confidence-aware action override: low confidence apps should not be blocked
	if action == "block" && record.AppConfidence > 0 && record.AppConfidence < 60 {
		// Downgrade block to alert for low-confidence identifications
		action = "alert"
		record.PolicyReason = "block_downgraded:low_confidence"
	}

	record.PolicyAction = action

	// 8. Enforce action
	if action == "block" {
		record.Blocked.Store(true)
	}

	return action
}

// feedDNSCache extracts DNS answer IPs and feeds them into the classifier's DNS cache.
// This builds the srcIP→dstIP→domain mapping used as evidence during classification.
// Also tracks DNS queries so we can match flows to recently-queried domains.
func (p *Pipeline) feedDNSCache(record *flow.FlowRecord, pkt *PacketInfo) {
	if p.dnsCache == nil || pkt.DNSQuery == "" {
		return
	}

	srcIP := net.IP(record.Key.SrcIP[:]).String()

	// Always record the DNS query — enables LookupBySrcIP even without seeing the response
	p.dnsCache.InsertQuery(srcIP, pkt.DNSQuery)

	// For DNS responses: extract the answer IPs and associate with the domain
	if pkt.SrcPort == 53 && pkt.Payload != nil && len(pkt.Payload) > 12 {
		ips := classifier.ParseDNSAnswers(pkt.Payload)
		for _, ip := range ips {
			if len(ip) > 6 && ip[:6] == "cname:" {
				continue
			}
			ttl := uint32(300)
			p.dnsCache.Insert(srcIP, pkt.DNSQuery, ip, pkt.DNSType, ttl)
		}
	}
}

// extractL7Metadata populates flow metadata from packet payload.
func (p *Pipeline) extractL7Metadata(pkt *PacketInfo, record *flow.FlowRecord) {
	if pkt.DNSQuery != "" && record.DNSQuery == "" {
		record.DNSQuery = pkt.DNSQuery
	}
	if pkt.SNI != "" && record.ServerName == "" {
		record.ServerName = pkt.SNI
	}
	if pkt.HTTPHost != "" && record.ServerName == "" {
		record.ServerName = pkt.HTTPHost
	}
}

// netIPFrom16 converts a [16]byte to net.IP.
func netIPFrom16(ip [16]byte) net.IP {
	return net.IP(ip[:])
}

// macToHex converts a 6-byte MAC address to colon-separated hex string.
func macToHex(mac [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}
