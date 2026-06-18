// Package capture provides high-performance packet capture using AF_XDP/eBPF,
// AF_PACKET, PCAP replay, or DPDK.
// Supports transparent bridge, router/gateway, and mirror modes.
package capture

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/sentinel-gateway/dataplane/config"
)

// Engine is the unified packet capture and forwarding engine.
// It dispatches to the mode-specific implementation based on configuration.
type Engine struct {
	cfg       config.CaptureConfig
	processFn ProcessFunc
	modeImpl  captureImpl

	// RawPacketHook is an optional callback that receives every captured
	// Ethernet frame (raw bytes) before parsing. It is called from the
	// capture hot path and must be fast and non-blocking.
	// Used by the Tor detection pcap writer.
	RawPacketHook func(data []byte, ts time.Time)

	running atomic.Bool
}

// captureImpl is the interface implemented by each capture mode.
type captureImpl interface {
	Start(ctx context.Context) error
	Stop()
	Stats() CaptureStats
}

// ProcessFunc is called for each captured packet.
type ProcessFunc func(packet *PacketInfo) string

// PacketInfo contains parsed packet fields for the capture → pipeline boundary.
// NOTE: Must have identical memory layout to engine.PacketInfo (in engine/pipeline.go)
// for the unsafe.Pointer cast in cmd/gateway/main.go.
type PacketInfo struct {
	SrcMAC     [6]byte
	DstMAC     [6]byte
	VLANID     uint16
	EtherType  uint16
	SrcIP      [16]byte
	DstIP      [16]byte
	IPProto    uint8
	SrcPort    uint16
	DstPort    uint16
	TCPFlags   uint8
	Payload    []byte
	PayloadLen int
	SNI        string
	HTTPHost   string
	HTTPURI    string
	HTTPMethod string
	DNSQuery   string
	DNSType    string
	TotalLen   uint32
}

// CaptureStats tracks capture engine performance.
type CaptureStats struct {
	PacketsReceived uint64
	PacketsDropped  uint64
	BytesReceived   uint64
	PacketsAllowed  uint64
	PacketsBlocked  uint64
}

// NewEngine creates a new capture engine for the configured mode.
func NewEngine(cfg config.CaptureConfig, deploymentMode string, processFn ProcessFunc) (*Engine, error) {
	e := &Engine{
		cfg:       cfg,
		processFn: processFn,
	}

	if deploymentMode == "mirror" && cfg.MirrorInterface == "" && cfg.LANInterface == "" && cfg.Mode != "pcap" {
		return nil, fmt.Errorf("mirror mode requires mirror_interface or lan_interface to be configured")
	}

	log.Info().
		Str("mode", cfg.Mode).
		Str("lan_interface", cfg.LANInterface).
		Str("mirror_interface", cfg.MirrorInterface).
		Msg("creating capture engine")

	return e, nil
}

// Start begins packet capture using the configured mode.
func (e *Engine) Start(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return fmt.Errorf("capture engine already running")
	}

	var impl captureImpl
	var err error

	switch e.cfg.Mode {
	case "af_xdp":
		impl, err = newAFXDPEngine(e.cfg, e.processFn, e.RawPacketHook)
		if err != nil {
			return fmt.Errorf("af_xdp init: %w", err)
		}
		log.Info().Msg("AF_XDP capture engine initialized")

	case "af_packet":
		impl, err = newAFPacketEngine(e.cfg, e.processFn, e.RawPacketHook)
		if err != nil {
			return fmt.Errorf("af_packet init: %w", err)
		}
		log.Info().Msg("AF_PACKET capture engine initialized")

	case "pcap":
		impl, err = newPcapEngine(e.cfg, e.processFn, e.RawPacketHook)
		if err != nil {
			return fmt.Errorf("pcap init: %w", err)
		}
		log.Info().Msg("PCAP capture engine initialized")

	case "dpdk":
		impl, err = newDPDKEngine(e.cfg, e.processFn, e.RawPacketHook)
		if err != nil {
			return fmt.Errorf("dpdk init: %w", err)
		}
		log.Info().Msg("DPDK capture engine initialized")

	default:
		return fmt.Errorf("unsupported capture mode: %q (supported: af_xdp, af_packet, pcap, dpdk)", e.cfg.Mode)
	}

	e.modeImpl = impl

	if err := impl.Start(ctx); err != nil {
		e.running.Store(false)
		return fmt.Errorf("start capture (%s): %w", e.cfg.Mode, err)
	}

	log.Info().
		Str("mode", e.cfg.Mode).
		Msg("packet capture started")

	return nil
}

// Stop halts packet capture.
func (e *Engine) Stop() {
	if !e.running.CompareAndSwap(true, false) {
		return
	}
	if e.modeImpl != nil {
		e.modeImpl.Stop()
	}
}

// Stats returns current capture statistics from the active mode engine.
func (e *Engine) Stats() CaptureStats {
	if e.modeImpl != nil {
		return e.modeImpl.Stats()
	}
	return CaptureStats{}
}

// DeploymentMode constants
type DeploymentMode string

const (
	ModeBridge DeploymentMode = "bridge"
	ModeRouter DeploymentMode = "router"
	ModeMirror DeploymentMode = "mirror"
)

// Ensure the sync/atomic package is used.
var _ = atomic.LoadUint64
