// Package capture — PCAP file replay capture.
//
// PCAP mode reads packets from a pcap/pcapng file and feeds them through
// the processing pipeline. This is primarily used for:
//   - Testing the pipeline with known traffic samples
//   - Benchmarking classification, DLP, and policy engines without live traffic
//   - Reproducing issues from captured pcap files
//
// The engine reads packets at line rate (no delay) by default, or with
// configurable inter-packet timing. The replay can loop the file.
//
// Usage:
//
//	dataplane.yaml:
//	  capture:
//	    mode: "pcap"
//	    pcap_path: "/var/lib/sentinel/traffic.pcap"   # via cfg
//	    pcap_loop: true                                # via cfg
//	    pcap_speed: 1.0                                # via cfg (1.0 = realtime)

package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/sentinel-gateway/dataplane/config"
)

// PcapEngine reads packets from a pcap file and feeds them to the pipeline.
type PcapEngine struct {
	cfg           config.CaptureConfig
	processFn     ProcessFunc
	rawPacketHook func(data []byte, ts time.Time)
	path          string
	loop          bool
	speed         float64 // speed multiplier (1.0 = original timing)
	stats         CaptureStats
	statsMu       sync.RWMutex
	running       atomic.Bool
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// newPcapEngine creates a new PCAP replay engine.
func newPcapEngine(cfg config.CaptureConfig, processFn ProcessFunc, rawPacketHook func(data []byte, ts time.Time)) (*PcapEngine, error) {
	return &PcapEngine{
		cfg:           cfg,
		processFn:     processFn,
		rawPacketHook: rawPacketHook,
		path:          cfg.PcapPath,
		loop:          cfg.PcapLoop,
		speed:         cfg.PcapSpeed,
	}, nil
}

// Start begins reading packets from the pcap file.
func (e *PcapEngine) Start(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return fmt.Errorf("already running")
	}

	if e.path == "" {
		return fmt.Errorf("pcap_path not configured")
	}
	if e.speed <= 0 {
		e.speed = 1.0
	}

	ctx, e.cancel = context.WithCancel(ctx)

	stat, err := os.Stat(e.path)
	if err != nil {
		return fmt.Errorf("pcap file: %w", err)
	}

	log.Info().
		Str("path", e.path).
		Int64("size", stat.Size()).
		Bool("loop", e.loop).
		Float64("speed", e.speed).
		Msg("PCAP capture engine starting")

	e.wg.Add(1)
	go e.replay(ctx)

	return nil
}

// replay reads and processes packets from the pcap file.
func (e *PcapEngine) replay(ctx context.Context) {
	defer e.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		if err := e.processFile(ctx); err != nil {
			log.Warn().Err(err).Msg("pcap replay error")
		}

		if !e.loop {
			log.Info().Msg("pcap replay finished (single pass)")
			return
		}

		log.Info().Msg("pcap replay looping")
	}
}

// processFile reads a single pcap file.
func (e *PcapEngine) processFile(ctx context.Context) error {
	f, err := os.Open(e.path)
	if err != nil {
		return fmt.Errorf("open pcap: %w", err)
	}
	defer f.Close()

	// Read pcap global header (24 bytes).
	// Magic: 0xa1b2c3d4 (microsecond) or 0xa1b23c4d (nanosecond) or 0xd4c3b2a1 (swapped).
	var globalHdr [24]byte
	if _, err := io.ReadFull(f, globalHdr[:]); err != nil {
		return fmt.Errorf("read pcap header: %w", err)
	}

	magic := binary.LittleEndian.Uint32(globalHdr[0:4])
	isSwapped := false

	switch magic {
	case 0xa1b2c3d4:
		// Microsecond timestamps, native byte order
	case 0xd4c3b2a1:
		// Microsecond timestamps, swapped byte order
		isSwapped = true
	case 0xa1b23c4d:
		// Nanosecond timestamps, native byte order
	case 0x4d3cb2a1:
		// Nanosecond timestamps, swapped byte order
		isSwapped = true
	default:
		return fmt.Errorf("unknown pcap magic: 0x%08x", magic)
	}

	var lastTs int64

	// Read packet records.
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		// Each packet record: ts_sec(4) + ts_usec(4) + caplen(4) + len(4) = 16 bytes
		var pktHdr [16]byte
		if _, err := io.ReadFull(f, pktHdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return fmt.Errorf("read packet header: %w", err)
		}

		var tsSec, tsUsec, caplen, origLen uint32
		if isSwapped {
			tsSec = binary.BigEndian.Uint32(pktHdr[0:4])
			tsUsec = binary.BigEndian.Uint32(pktHdr[4:8])
			caplen = binary.BigEndian.Uint32(pktHdr[8:12])
			origLen = binary.BigEndian.Uint32(pktHdr[12:16])
		} else {
			tsSec = binary.LittleEndian.Uint32(pktHdr[0:4])
			tsUsec = binary.LittleEndian.Uint32(pktHdr[4:8])
			caplen = binary.LittleEndian.Uint32(pktHdr[8:12])
			origLen = binary.LittleEndian.Uint32(pktHdr[12:16])
		}

		if caplen == 0 || caplen > 65536 {
			continue
		}

		// Read packet data.
		pktData := make([]byte, caplen)
		if _, err := io.ReadFull(f, pktData); err != nil {
			return fmt.Errorf("read packet data: %w", err)
		}

		// Calculate timing.
		currentTs := int64(tsSec)*1_000_000 + int64(tsUsec)
		if lastTs != 0 && e.speed > 0 && !e.loop {
			delta := currentTs - lastTs
			if delta > 0 && e.speed > 0 {
				delay := time.Duration(float64(delta) / e.speed)
				if delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return nil
					case <-timer.C:
					}
				}
			}
		}
		lastTs = currentTs

		// Parse and process.
		pkt := parsePacket(pktData)
		if pkt == nil {
			continue
		}
		pkt.TotalLen = origLen

		// Feed raw packet to hook (Tor detection pcap writer).
		if e.rawPacketHook != nil {
			ts := time.Unix(int64(tsSec), int64(tsUsec)*1000)
			e.rawPacketHook(pktData, ts)
		}

		_ = e.processFn(pkt)

		e.statsMu.Lock()
		e.stats.PacketsReceived++
		e.stats.BytesReceived += uint64(origLen)
		e.statsMu.Unlock()
	}
}

// Stop halts PCAP replay.
func (e *PcapEngine) Stop() {
	if !e.running.CompareAndSwap(true, false) {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	e.wg.Wait()
}

// Stats returns current capture statistics.
func (e *PcapEngine) Stats() CaptureStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}
