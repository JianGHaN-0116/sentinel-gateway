// Package output provides async batched ClickHouse writes.
// Decouples the hot data path from database I/O.
package output

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/rs/zerolog/log"

	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/dlp"
)

// Pipeline handles async batched output to ClickHouse and PostgreSQL.
type Pipeline struct {
	cfg        config.OutputConfig
	chCfg      config.ClickHouseConfig
	chConn     clickhouse.Conn

	// Ring buffers for each event type
	flowBuf      chan *FlowLogEntry
	dnsBuf       chan *DNSLogEntry
	tlsBuf       chan *TLSLogEntry
	policyBuf    chan *PolicyHitEntry
	dlpBuf       chan *dlp.DLPHit
	metricsBuf   chan *MetricEntry
	appIdentBuf  chan *AppIdentificationEntry

	wg          sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
}

// FlowLogEntry for ClickHouse flow_logs table.
type FlowLogEntry struct {
	Timestamp     time.Time
	TraceID       string
	SrcIP         string
	SrcPort       uint16
	DstIP         string
	DstPort       uint16
	Protocol      string
	BytesUp       uint64
	BytesDown     uint64
	PacketsUp     uint64
	PacketsDown   uint64
	DurationMs    uint64
	UserID        string
	DeviceID      string
	AppID         string
	AppCategory   string
	AppConfidence uint8    // Post-upgrade: 0-100
	EvidenceChain string   // Post-upgrade: pipe-separated evidence
	MatchedRuleIDs []string // Post-upgrade: matched rule identifiers
	RiskScore     uint16
	Action        string
	VPNProbability float64 // Post-upgrade: VPN detection probability 0-1
	VPNType        string  // Post-upgrade: VPN type classification
}

// DNSLogEntry for ClickHouse dns_logs table.
type DNSLogEntry struct {
	Timestamp   time.Time
	TraceID     string
	SrcIP       string
	UserID      string
	DeviceID    string
	Query       string
	QType       string
	Answer      string
	AppID       string
	RiskLevel   string
	Action      string
}

// TLSLogEntry for ClickHouse tls_logs table.
type TLSLogEntry struct {
	Timestamp    time.Time
	TraceID      string
	SrcIP        string
	DstIP        string
	DstPort      uint16
	SNI          string
	JA3          string
	JA4          string
	ALPN         string
	CertSubject  string
	CertIssuer   string
	AppID        string
	AppCategory  string
	Action       string
}

// PolicyHitEntry for ClickHouse policy_hit_logs table.
type PolicyHitEntry struct {
	Timestamp    time.Time
	TraceID      string
	PolicyID     uint64
	PolicyName   string
	SrcIP        string
	UserID       string
	DeviceID     string
	AppID        string
	AppCategory  string
	RiskScore    uint16
	Action       string
	Reason       string
}

// MetricEntry for ClickHouse system_metrics table.
type MetricEntry struct {
	Timestamp          time.Time
	CPUPercent         float32
	MemoryUsedBytes    uint64
	MemoryTotalBytes   uint64
	ThroughputMbps     float32
	ActiveFlows        uint32
	PacketsDropped     uint64
	PolicyCacheHits    uint64
	PolicyCacheMisses  uint64
}

// AppIdentificationEntry for ClickHouse app_identification_logs table.
type AppIdentificationEntry struct {
	Timestamp        time.Time
	FlowID           string
	SrcIP            string
	SrcMAC           string
	UserID           string
	DeviceID         string
	DstIP            string
	DstPort          uint16
	Protocol         string
	AppID            string
	AppName          string
	AppCategory      string
	Confidence       uint8
	DNSDomain        string
	SNI              string
	HTTPHost         string
	URLPath          string
	JA3              string
	JA4              string
	CertSubject      string
	CertIssuer       string
	MatchedRuleIDs   []string
	MatchedEvidence  []string
	EvidenceChain    string
	FeatureVersion   string
	LocalRuleVersion string
	Action           string
	PolicyID         uint64
	Reason           string
}

// NewPipeline creates a new async output pipeline.
func NewPipeline(outCfg config.OutputConfig, chCfg config.ClickHouseConfig) *Pipeline {
	bufSize := outCfg.BufferSize
	return &Pipeline{
		cfg:        outCfg,
		chCfg:      chCfg,
		flowBuf:    make(chan *FlowLogEntry, bufSize),
		dnsBuf:     make(chan *DNSLogEntry, bufSize/10),
		tlsBuf:     make(chan *TLSLogEntry, bufSize/10),
		policyBuf:  make(chan *PolicyHitEntry, bufSize/10),
		dlpBuf:     make(chan *dlp.DLPHit, bufSize/10),
		metricsBuf: make(chan *MetricEntry, bufSize/100),
		appIdentBuf: make(chan *AppIdentificationEntry, bufSize/10),
	}
}

// Start connects to ClickHouse and begins async writes.
func (p *Pipeline) Start(ctx context.Context) error {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{fmt.Sprintf("%s:%d", p.chCfg.Host, p.chCfg.Port)},
		Auth: clickhouse.Auth{
			Database: p.chCfg.Database,
			Username: p.chCfg.Username,
			Password: p.chCfg.Password,
		},
		MaxOpenConns:     10,
		MaxIdleConns:     5,
		ConnOpenStrategy: clickhouse.ConnOpenInOrder,
	})
	if err != nil {
		return fmt.Errorf("connect to ClickHouse: %w", err)
	}
	p.chConn = conn

	p.ctx, p.cancel = context.WithCancel(ctx)

	// Start worker goroutines (one per event type)
	for i := 0; i < p.cfg.Workers; i++ {
		p.wg.Add(1)
		go p.flowWriter()
	}
	p.wg.Add(1)
	go p.dlpWriter()
	p.wg.Add(1)
	go p.metricsCollector()
	p.wg.Add(1)
	go p.appIdentWriter()

	log.Info().
		Int("workers", p.cfg.Workers).
		Int("batch_size", p.cfg.BatchSize).
		Msg("output pipeline started")

	return nil
}

// Stop gracefully shuts down the output pipeline.
func (p *Pipeline) Stop() {
	if p.cancel != nil {
		p.cancel()
	}
	p.wg.Wait()
	if p.chConn != nil {
		p.chConn.Close()
	}
	log.Info().Msg("output pipeline stopped")
}

// PushFlowEvent enqueues a flow log for async writing.
func (p *Pipeline) PushFlowEvent(entry *FlowLogEntry) {
	select {
	case p.flowBuf <- entry:
	default:
		// Buffer full — drop event (flow logs are sampled, not critical)
		log.Warn().Msg("flow buffer full, dropping event")
	}
}

// PushDLPEvent enqueues a DLP event (never dropped).
func (p *Pipeline) PushDLPEvent(hit *dlp.DLPHit) {
	select {
	case p.dlpBuf <- hit:
	default:
		// DLP events are critical — block until space
		p.dlpBuf <- hit
	}
}

// PushPolicyHit enqueues a policy hit log.
func (p *Pipeline) PushPolicyHit(entry *PolicyHitEntry) {
	select {
	case p.policyBuf <- entry:
	default:
		p.policyBuf <- entry // Policy hits are important
	}
}

// PushAppIdentification sends an application identification result to ClickHouse.
func (p *Pipeline) PushAppIdentification(entry *AppIdentificationEntry) {
	select {
	case p.appIdentBuf <- entry:
	default:
		// Non-blocking drop — identification logs are valuable but
		// must not stall the hot path under extreme load.
	}
}

func (p *Pipeline) flowWriter() {
	defer p.wg.Done()
	batch := make([]*FlowLogEntry, 0, p.cfg.BatchSize)
	ticker := time.NewTicker(p.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			p.flushFlows(batch)
			return
		case entry := <-p.flowBuf:
			batch = append(batch, entry)
			if len(batch) >= p.cfg.BatchSize {
				p.flushFlows(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				p.flushFlows(batch)
				batch = batch[:0]
			}
		}
	}
}

func (p *Pipeline) flushFlows(batch []*FlowLogEntry) {
	if len(batch) == 0 || p.chConn == nil {
		return
	}

	b, err := p.chConn.PrepareBatch(p.ctx, "INSERT INTO flow_logs")
	if err != nil {
		log.Error().Err(err).Msg("failed to prepare flow batch")
		return
	}

	for _, entry := range batch {
		err := b.Append(
			entry.Timestamp, entry.TraceID, entry.SrcIP, entry.SrcPort,
			entry.DstIP, entry.DstPort, entry.Protocol, entry.BytesUp,
			entry.BytesDown, entry.PacketsUp, entry.PacketsDown,
			entry.DurationMs, entry.UserID, entry.DeviceID,
			entry.AppID, entry.AppCategory, entry.RiskScore, entry.Action,
			entry.AppConfidence, entry.EvidenceChain, entry.MatchedRuleIDs,
			entry.VPNProbability, entry.VPNType,
		)
		if err != nil {
			log.Error().Err(err).Msg("failed to append flow entry")
		}
	}

	if err := b.Send(); err != nil {
		log.Error().Err(err).Int("batch_size", len(batch)).Msg("failed to send flow batch")
	}
}

func (p *Pipeline) dlpWriter() {
	defer p.wg.Done()
	batch := make([]*dlp.DLPHit, 0, p.cfg.BatchSize/10)
	ticker := time.NewTicker(p.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			p.flushDLP(batch)
			return
		case hit := <-p.dlpBuf:
			batch = append(batch, hit)
			if len(batch) >= p.cfg.BatchSize/10 {
				p.flushDLP(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				p.flushDLP(batch)
				batch = batch[:0]
			}
		}
	}
}

func (p *Pipeline) flushDLP(batch []*dlp.DLPHit) {
	if len(batch) == 0 || p.chConn == nil {
		return
	}

	b, err := p.chConn.PrepareBatch(p.ctx, "INSERT INTO dlp_events")
	if err != nil {
		log.Error().Err(err).Msg("failed to prepare DLP batch")
		return
	}

	now := time.Now()
	for _, hit := range batch {
		err := b.Append(
			now, hit.TraceID, hit.UserID, hit.DeviceID,
			hit.SrcIP, hit.DstIP, hit.DstDomain, hit.AppID,
			"", "", hit.SensitiveType, hit.SensitiveCount,
			hit.RiskLevel, hit.Action, hit.EvidenceHash, hit.MaskedExcerpt,
		)
		if err != nil {
			log.Error().Err(err).Msg("failed to append DLP entry")
		}
	}

	if err := b.Send(); err != nil {
		log.Error().Err(err).Int("batch_size", len(batch)).Msg("failed to send DLP batch")
	}
}

func (p *Pipeline) metricsCollector() {
	defer p.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			// Collect and write system metrics
			// In production: read from /proc, runtime.MemStats, etc.
		}
	}
}

// appIdentWriter writes application identification logs to ClickHouse.
func (p *Pipeline) appIdentWriter() {
	defer p.wg.Done()
	batch := make([]*AppIdentificationEntry, 0, p.cfg.BatchSize)
	ticker := time.NewTicker(p.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			p.flushAppIdent(batch)
			return
		case entry := <-p.appIdentBuf:
			batch = append(batch, entry)
			if len(batch) >= p.cfg.BatchSize {
				p.flushAppIdent(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				p.flushAppIdent(batch)
				batch = batch[:0]
			}
		}
	}
}

func (p *Pipeline) flushAppIdent(batch []*AppIdentificationEntry) {
	if len(batch) == 0 || p.chConn == nil {
		return
	}

	insertSQL := `INSERT INTO sentinel_events.app_identification_logs
		(timestamp, flow_id, src_ip, src_mac, user_id, device_id,
		 dst_ip, dst_port, protocol, app_id, app_name, app_category, confidence,
		 dns_domain, sni, http_host, url_path, ja3, ja4, cert_subject, cert_issuer,
		 matched_rule_ids, matched_evidence, evidence_chain,
		 feature_version, local_rule_version, action, policy_id, reason)`

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tx, err := p.chConn.PrepareBatch(ctx, insertSQL)
	if err != nil {
		log.Warn().Err(err).Msg("failed to prepare app ident batch")
		return
	}

	for _, entry := range batch {
		if err := tx.Append(
			entry.Timestamp, entry.FlowID,
			entry.SrcIP, entry.SrcMAC, entry.UserID, entry.DeviceID,
			entry.DstIP, entry.DstPort, entry.Protocol,
			entry.AppID, entry.AppName, entry.AppCategory, entry.Confidence,
			entry.DNSDomain, entry.SNI, entry.HTTPHost, entry.URLPath,
			entry.JA3, entry.JA4, entry.CertSubject, entry.CertIssuer,
			entry.MatchedRuleIDs, entry.MatchedEvidence, entry.EvidenceChain,
			entry.FeatureVersion, entry.LocalRuleVersion,
			entry.Action, entry.PolicyID, entry.Reason,
		); err != nil {
			log.Warn().Err(err).Msg("failed to append app ident entry")
			continue
		}
	}

	if err := tx.Send(); err != nil {
		log.Warn().Err(err).Int("count", len(batch)).Msg("failed to flush app ident batch")
		return
	}

	log.Debug().Int("count", len(batch)).Msg("app identification batch flushed")
}
