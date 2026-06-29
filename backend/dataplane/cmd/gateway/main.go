// Sentinel Gateway — High-Performance Data Plane
// 10Gbps packet processing engine using eBPF/AF_XDP.
//
// Architecture:
//   Capture → Flow Table → Classifier → Policy Engine → DLP → Risk Scorer → Action → Output
//
// All components run lock-free with per-CPU sharding where possible.
// AI never enters the main data path.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"strings"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	_ "go.uber.org/automaxprocs"

	"github.com/sentinel-gateway/dataplane/capture"
	"github.com/sentinel-gateway/dataplane/classifier"
	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/dlp"
	"github.com/sentinel-gateway/dataplane/engine"
	"github.com/sentinel-gateway/dataplane/flow"
	"github.com/sentinel-gateway/dataplane/output"
	"github.com/sentinel-gateway/dataplane/pgdb"
	"github.com/sentinel-gateway/dataplane/policy"
	"github.com/sentinel-gateway/dataplane/risk"
	"github.com/sentinel-gateway/dataplane/tor"
)

var (
	configPath = flag.String("config", "/etc/sentinel/dataplane.yaml", "path to config file")
	debug      = flag.Bool("debug", false, "enable debug logging")
)

func main() {
	flag.Parse()

	// Initialize structured JSON logging
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMs
	if *debug {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
	} else {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	log.Info().
		Int("gomaxprocs", runtime.GOMAXPROCS(0)).
		Int("num_cpu", runtime.NumCPU()).
		Msg("Sentinel Gateway Data Plane starting")

	// ─── Load Configuration ────────────────────────────────────────
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to load configuration")
	}
	log.Info().Str("mode", cfg.DeploymentMode).Msg("configuration loaded")

	// ─── Initialize Core Components ────────────────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Flow table — lock-free concurrent flow tracking
	flowTable := flow.NewTable(cfg.FlowTable.MaxEntries, cfg.FlowTable.TimeoutSeconds)
	log.Info().Int("max_entries", cfg.FlowTable.MaxEntries).Msg("flow table initialized")

	// Application classifier — L7 protocol identification
	appClassifier := classifier.NewEngine(cfg.Classifier)
	log.Info().Msg("application classifier initialized")

	// Policy engine — rule matching and action resolution
	policyEngine := policy.NewEngine(cfg.Policy)
	log.Info().Msg("policy engine initialized")

	// DLP detector — sensitive data scanning
	dlpDetector := dlp.NewDetector(cfg.DLP)
	log.Info().Msg("DLP detector initialized")

	// Risk scorer — zero-trust risk evaluation
	riskScorer := risk.NewScorer(cfg.Risk)
	log.Info().Msg("risk scorer initialized")

	// Output pipeline — async batch writes to ClickHouse
	outputPipeline := output.NewPipeline(cfg.Output, cfg.ClickHouse)
	if err := outputPipeline.Start(ctx); err != nil {
		log.Fatal().Err(err).Msg("failed to start output pipeline")
	}
	defer outputPipeline.Stop()
	log.Info().Msg("output pipeline started")

	// ─── Connect to PostgreSQL & Load Rules ────────────────────────
	dbLoader, err := pgdb.NewLoader(cfg.PostgreSQL)
	if err != nil {
		log.Warn().Err(err).Msg("PostgreSQL not available — rules will be loaded when connection is established")
	} else {
		defer dbLoader.Close()
		loadAllRules(dbLoader, appClassifier, policyEngine, dlpDetector)

		// Start periodic rule reload
		go periodicRuleReload(ctx, dbLoader, appClassifier, policyEngine, dlpDetector, cfg.Policy.CacheRefreshInterval)

		// Start periodic flow export to ClickHouse
		go periodicFlowExport(ctx, flowTable, outputPipeline, cfg.FlowTable.TimeoutSeconds)

		// Start periodic device discovery — scans flow table MAC→IP mapping → PostgreSQL
		go periodicDeviceDiscovery(ctx, flowTable, dbLoader)
	}

	// ─── Tor Detection PCAP Writer ───────────────────────────────────
	var torWriter *tor.PcapWriter
	if cfg.Tor.Enabled {
		torWriter = tor.NewPcapWriter(tor.PcapWriterConfig{
			OutputDir:         cfg.Tor.OutputDir,
			MaxPacketsPerFile: cfg.Tor.MaxPacketsPerFile,
		})
		if err := torWriter.Start(); err != nil {
			log.Error().Err(err).Msg("failed to start tor pcap writer")
		} else {
			defer torWriter.Stop()
			log.Info().Msg("tor pcap writer started (detection runs in management API)")
		}
	}

	// ─── Build Processing Pipeline ────────────────────────────────

	pipeline := engine.NewPipeline(engine.PipelineConfig{
		FlowTable:      flowTable,
		Classifier:     appClassifier,
		PolicyEngine:   policyEngine,
		DLPDetector:    dlpDetector,
		RiskScorer:     riskScorer,
		Output:         outputPipeline,
		DeploymentMode: cfg.DeploymentMode,
	})

	// ─── Start Packet Capture ──────────────────────────────────────

	var captureEngine *capture.Engine
	captureStarted := false

	// tryStartCapture attempts to load capture config from PostgreSQL and start capture.
	// Returns true once capture is successfully started.
	tryStartCapture := func() bool {
		if captureStarted {
			return true
		}
		if dbLoader == nil {
			return false
		}

		dbCaptureCfg, err := dbLoader.LoadCaptureConfig()
		if err != nil || dbCaptureCfg == nil || !dbCaptureCfg.Initialized {
			return false
		}

		// Apply config from PostgreSQL.
		cfg.DeploymentMode = dbCaptureCfg.DeploymentMode
		cfg.Capture.Mode = dbCaptureCfg.CaptureMode
		cfg.Capture.LANInterface = dbCaptureCfg.LANInterface
		cfg.Capture.WANInterface = dbCaptureCfg.WANInterface
		cfg.Capture.MgmtInterface = dbCaptureCfg.MgmtInterface
		cfg.Capture.MirrorInterface = dbCaptureCfg.MirrorInterface
		if dbCaptureCfg.MTU > 0 {
			cfg.Capture.MTU = dbCaptureCfg.MTU
		}
		// Update pipeline direction filter with the real deployment mode.
		pipeline.SetDeploymentMode(cfg.DeploymentMode)

		// Configure bandwidth monitoring interface for system_metrics.
		// Uses the same interface as the capture engine:
		// mirror_interface first (mirror mode), then lan_interface (bridge/router mode).
		netIface := cfg.Capture.MirrorInterface
		if netIface == "" {
			netIface = cfg.Capture.LANInterface
		}
		outputPipeline.SetNetworkInterface(netIface, flowTable)

		log.Info().
			Str("deployment_mode", cfg.DeploymentMode).
			Str("capture_mode", cfg.Capture.Mode).
			Str("lan", cfg.Capture.LANInterface).
			Str("wan", cfg.Capture.WANInterface).
			Str("mirror", cfg.Capture.MirrorInterface).
			Msg("capture configuration loaded from PostgreSQL")

		engine, err := capture.NewEngine(cfg.Capture, cfg.DeploymentMode, func(cpkt *capture.PacketInfo) string {
			return pipeline.Process((*engine.PacketInfo)(unsafe.Pointer(cpkt)))
		})
		if err != nil {
			log.Warn().Err(err).Msg("capture engine creation failed — will retry")
			return false
		}

		// Register Tor pcap writer as the raw packet hook.
		if torWriter != nil {
			engine.RawPacketHook = torWriter.WritePacket
		}

		if err := engine.Start(ctx); err != nil {
			log.Warn().Err(err).Msg("capture engine start failed — will retry")
			return false
		}

		captureEngine = engine
		captureStarted = true

		log.Info().
			Str("capture_mode", cfg.Capture.Mode).
			Str("lan_iface", cfg.Capture.LANInterface).
			Str("wan_iface", cfg.Capture.WANInterface).
			Msg("packet capture started — data plane is live")
		return true
	}

	// Initial attempt — may fail if setup wizard hasn't finished yet.
	if tryStartCapture() {
		defer captureEngine.Stop()
	} else {
		log.Info().Msg("system not yet initialized — capture will auto-start after setup wizard completes")
		// Poll until setup is complete, then start capture.
		go periodicCaptureRecheck(ctx, &captureStarted, tryStartCapture)
	}

	// ─── Wait for Shutdown Signal ──────────────────────────────────

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	sig := <-sigCh
	log.Info().Str("signal", sig.String()).Msg("shutting down data plane")

	cancel()

	// Graceful shutdown
	if captureEngine != nil {
		captureEngine.Stop()
	}
	outputPipeline.Stop()

	log.Info().Msg("Sentinel Gateway Data Plane stopped")
	_ = fmt.Sprintf // suppress unused import
}

// loadAllRules loads rules from PostgreSQL into all engines.
func loadAllRules(db *pgdb.Loader, c *classifier.Engine, p *policy.Engine, d *dlp.Detector) {
	// Load app signatures
	sigs, err := db.LoadAppSignatures()
	if err != nil {
		log.Warn().Err(err).Msg("failed to load app signatures from PostgreSQL")
	} else {
		c.LoadSignatures(sigs)
		log.Info().Int("count", len(sigs)).Msg("app signatures loaded from PostgreSQL")
	}

	// Load local calibration rules
	localRules, err := db.LoadLocalRules()
	if err != nil {
		log.Warn().Err(err).Msg("failed to load local calibration rules from PostgreSQL")
	} else {
		idx := classifier.NewLocalRuleIndex()
		idx.LoadRules(localRules)
		c.SetLocalRules(idx)
		log.Info().Int("count", len(localRules)).Msg("local calibration rules loaded from PostgreSQL")
	}

	// Load feature setup config (confidence thresholds)
	featureCfg, err := db.LoadFeatureSetup()
	if err != nil {
		log.Warn().Err(err).Msg("failed to load feature setup config from PostgreSQL")
	} else if featureCfg != nil {
		log.Info().
			Int("block_confidence", featureCfg.BlockConfidenceThreshold).
			Int("low_confidence", featureCfg.LowConfidenceThreshold).
			Bool("local_calibration", featureCfg.EnableLocalCalibration).
			Msg("feature setup config loaded from PostgreSQL")
	}

	// Load policy rules
	rules, err := db.LoadPolicyRules()
	if err != nil {
		log.Warn().Err(err).Msg("failed to load policy rules from PostgreSQL")
	} else {
		p.LoadRules(rules)
		log.Info().Int("count", len(rules)).Msg("policy rules loaded from PostgreSQL")
	}

	// Load DLP rules
	dlpRules, err := db.LoadDLPRules()
	if err != nil {
		log.Warn().Err(err).Msg("failed to load DLP rules from PostgreSQL")
	} else {
		d.LoadRules(dlpRules)
		log.Info().Int("count", len(dlpRules)).Msg("DLP rules loaded from PostgreSQL")
	}
}

// periodicRuleReload reloads rules from PostgreSQL at the configured interval.
func periodicRuleReload(ctx context.Context, db *pgdb.Loader, c *classifier.Engine, p *policy.Engine, d *dlp.Detector, intervalSec int) {
	if intervalSec <= 0 {
		intervalSec = 30
	}
	ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
	defer ticker.Stop()

	log.Info().Int("interval_sec", intervalSec).Msg("periodic rule reload started")
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			loadAllRules(db, c, p, d)
		}
	}
}

// periodicFlowExport periodically dumps completed/expired flows to ClickHouse
// and pushes active flow snapshots for real-time dashboards.
func periodicFlowExport(ctx context.Context, ft *flow.Table, out *output.Pipeline, timeoutSec int) {
	snapshotInterval := 2 * time.Second
	cleanupInterval := time.Duration(timeoutSec) * time.Second
	if cleanupInterval <= 0 {
		cleanupInterval = 300 * time.Second
	}
	// Snapshot more frequently so the dashboard stays current
	if snapshotInterval > cleanupInterval/2 {
		snapshotInterval = cleanupInterval / 2
	}
	if snapshotInterval < 1*time.Second {
		snapshotInterval = 1 * time.Second
	}

	snapshotTicker := time.NewTicker(snapshotInterval)
	cleanupTicker := time.NewTicker(cleanupInterval)
	defer snapshotTicker.Stop()
	defer cleanupTicker.Stop()

	log.Info().
		Dur("snapshot_interval", snapshotInterval).
		Dur("cleanup_interval", cleanupInterval).
		Msg("periodic flow export started")

	for {
		select {
		case <-ctx.Done():
			return
		case <-snapshotTicker.C:
			// Push current counters for all active flows (keeps dashboard live)
			count := ft.ForEachFlow(func(rec *flow.FlowRecord) {
				out.PushFlowEvent(flowRecordToEntry(rec))
			})
			if count > 0 {
				log.Debug().Int("flows", count).Msg("flow snapshot exported")
			}
		case <-cleanupTicker.C:
			// Remove expired flows, exporting them one last time
			removed := ft.CleanupAndExport(func(rec *flow.FlowRecord) {
				out.PushFlowEvent(flowRecordToEntry(rec))
			})
			if removed > 0 {
				log.Debug().Int("removed", removed).Msg("expired flows cleaned up")
			}
		}
	}
}

// periodicDeviceDiscovery periodically scans the flow table for MAC→IP mappings
// and upserts discovered devices into PostgreSQL.
func periodicDeviceDiscovery(ctx context.Context, ft *flow.Table, loader *pgdb.Loader) {
	if loader == nil {
		return
	}
	interval := 30 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	log.Info().Dur("interval", interval).Msg("device discovery started")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			discoverDevices(ft, loader)
		}
	}
}

// periodicCaptureRecheck periodically checks if the system has been initialized
// and starts packet capture when it transitions from uninitialized → initialized.
func periodicCaptureRecheck(ctx context.Context, started *bool, tryStart func() bool) {
	interval := 10 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if *started {
				return // Already running, no need to keep checking.
			}
			if tryStart() {
				log.Info().Msg("capture auto-started after system initialization")
				return
			}
		}
	}
}

// discoverDevices scans the flow table once and upserts discovered MAC→IP pairs.
func discoverDevices(ft *flow.Table, loader *pgdb.Loader) {
	// MAC → best routable IP (prefer global unicast over link-local)
	seen := make(map[string]string)
	totalFlows := 0
	noDeviceID := 0
	invalidIP := 0

	ft.ForEachFlow(func(rec *flow.FlowRecord) {
		totalFlows++
		if rec.DeviceID == "" {
			noDeviceID++
			return
		}
		ip := net.IP(rec.Key.SrcIP[:]).String()
		ipNet := net.ParseIP(ip)
		if ipNet == nil || !isValidDeviceIP(ipNet) {
			invalidIP++
			return
		}
		existing, exists := seen[rec.DeviceID]
		if !exists || ipQuality(ipNet) > ipQuality(net.ParseIP(existing)) {
			seen[rec.DeviceID] = ip
		}
	})

	discovered := 0
	for mac, ip := range seen {
		if err := loader.UpsertDevice(mac, ip); err != nil {
			log.Warn().Err(err).Str("mac", mac).Msg("failed to upsert device")
			continue
		}
		discovered++
	}

	log.Info().Int("total_flows", totalFlows).Int("no_device_id", noDeviceID).Int("invalid_ip", invalidIP).Int("devices", discovered).Int("candidates", len(seen)).Msg("device discovery scan")
}

// isValidDeviceIP returns true for unicast addresses suitable for device registration.
// For IPv6, only 2000::/3 global unicast addresses are accepted.
// Rejects link-local, multicast, unspecified, loopback, ULA, and other non-routable ranges.
func isValidDeviceIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Reject 0.0.0.0/8 and 169.254.0.0/16 (link-local)
		if v4[0] == 0 || (v4[0] == 169 && v4[1] == 254) {
			return false
		}
		return true
	}
	// IPv6: only 2000::/3 global unicast
	return ip[0]&0xE0 == 0x20
}

// ipQuality returns a score for preferring global over limited-scope addresses.
func ipQuality(ip net.IP) int {
	if ip == nil {
		return -1
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.IsPrivate() {
			return 2 // RFC1918
		}
		return 3 // public IPv4
	}
	// IPv6: global unicast (2000::/3) > everything else
	if ip[0]&0xE0 == 0x20 {
		return 1
	}
	return 0
}

// flowRecordToEntry converts a FlowRecord to a FlowLogEntry for ClickHouse.
func flowRecordToEntry(rec *flow.FlowRecord) *output.FlowLogEntry {
	now := time.Now()
	lastSeen, _ := rec.LastSeen.Load().(time.Time)

	srcIP := net.IP(rec.Key.SrcIP[:]).String()
	dstIP := net.IP(rec.Key.DstIP[:]).String()

	proto := "tcp"
	if rec.Key.Protocol == 17 {
		proto = "udp"
	} else if rec.Key.Protocol == 1 {
		proto = "icmp"
	}

	// Swap(0) returns the current value and resets to zero atomically,
	// so each ClickHouse row carries only the delta since the last export.
	bytesUp := rec.BytesUp.Swap(0)
	bytesDown := rec.BytesDown.Swap(0)
	packetsUp := rec.PacketsUp.Swap(0)
	packetsDown := rec.PacketsDown.Swap(0)

	durationMs := uint64(lastSeen.Sub(rec.FirstSeen).Milliseconds())

	action := rec.PolicyAction
	if action == "" {
		action = "allow"
	}

	matchedRuleIDs := splitPipe(rec.MatchedRuleIDs)

	return &output.FlowLogEntry{
		Timestamp:     now,
		TraceID:       rec.TraceID,
		SrcIP:         srcIP,
		SrcPort:       rec.Key.SrcPort,
		DstIP:         dstIP,
		DstPort:       rec.Key.DstPort,
		Protocol:      proto,
		BytesUp:       bytesUp,
		BytesDown:     bytesDown,
		PacketsUp:     packetsUp,
		PacketsDown:   packetsDown,
		DurationMs:    durationMs,
		UserID:        rec.UserID,
		DeviceID:      rec.DeviceID,
		AppID:         rec.AppID,
		AppCategory:   rec.AppCategory,
		AppConfidence: rec.AppConfidence,
		EvidenceChain: rec.EvidenceChain,
		MatchedRuleIDs: matchedRuleIDs,
		RiskScore:     uint16(rec.RiskScore.Load()),
		Action:        action,
		VPNProbability: rec.VPNProbability,
		VPNType:        rec.VPNType,
	}
}

// splitPipe splits a pipe-separated string into a slice, returning nil if empty.
func splitPipe(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "|")
}
