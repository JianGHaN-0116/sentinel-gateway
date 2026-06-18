// Package tor provides Tor traffic detection support for the Sentinel Gateway.
//
// Architecture (matches VPN detection pattern):
//
//	Dataplane                  Management API
//	─────────                  ──────────────
//	PcapWriter ──pcap files──► TorDetector (DF 1D-CNN)
//	(write only)               scheduler scans dir
//	                           stores results in ClickHouse
//
// The dataplane only writes pcap files; actual ML inference runs in the
// Management API side via the app.services.tor module.
//
// The Detector interface and NoopDetector below serve as documentation
// and reference for a potential future dataplane-side detection path.
package tor

import (
	"context"

	"github.com/rs/zerolog/log"
)

// Result is the outcome of a Tor detection run on a pcap file.
type Result struct {
	PcapPath     string  `json:"pcap_path"`
	IsTor        bool    `json:"is_tor"`
	Confidence   float64 `json:"confidence"`   // 0.0–1.0
	Details      string  `json:"details"`      // human-readable explanation
	ModelVersion string  `json:"model_version"` // which model produced this result
}

// Detector is the interface for Tor traffic detection models.
//
// Implementations receive a path to a pcap file (containing up to
// max_packets_per_file packets) and return a detection Result.
//
// Detect is called from a background goroutine and may block; the
// PcapWriter will continue buffering the next batch concurrently.
type Detector interface {
	// Detect analyses a pcap file and returns whether it contains Tor traffic.
	Detect(ctx context.Context, pcapPath string) (*Result, error)

	// Name returns a human-readable identifier for this detector (e.g. "tor-detect-v1").
	Name() string

	// Version returns the model version string.
	Version() string
}

// NoopDetector is a placeholder that always returns a negative result.
// Replace it with a real model when available.
type NoopDetector struct{}

func (n *NoopDetector) Detect(ctx context.Context, pcapPath string) (*Result, error) {
	log.Debug().Str("pcap", pcapPath).Msg("tor detection skipped (noop detector)")
	return &Result{
		PcapPath:     pcapPath,
		IsTor:        false,
		Confidence:   0,
		Details:      "noop detector — model not configured",
		ModelVersion: "noop",
	}, nil
}

func (n *NoopDetector) Name() string    { return "noop" }
func (n *NoopDetector) Version() string { return "0.0.0" }

// Ensure NoopDetector satisfies the interface.
var _ Detector = (*NoopDetector)(nil)
