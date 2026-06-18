package tor

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
)

// PcapWriter buffers raw Ethernet frames and periodically flushes them as
// pcap files. Each file holds exactly maxPackets packets. Files are written
// to the configured output directory for later processing by the Tor detection
// service running in the Management API.
//
// All public methods are safe for concurrent use.
type PcapWriter struct {
	cfg     PcapWriterConfig
	buf     []rawPacket
	bufMu   sync.Mutex
	seq     atomic.Uint64
	writeCh chan []rawPacket // batch hand-off to background writer
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started atomic.Bool
}

// PcapWriterConfig holds configuration for the pcap writer.
type PcapWriterConfig struct {
	// OutputDir is the directory where pcap files are written.
	// Defaults to "/var/lib/sentinel/tor_captures".
	OutputDir string

	// MaxPacketsPerFile is the number of packets per pcap file.
	// Defaults to 5000.
	MaxPacketsPerFile int
}

// rawPacket is a captured Ethernet frame with its arrival timestamp.
type rawPacket struct {
	Data      []byte
	Timestamp time.Time
}

// NewPcapWriter creates a new PcapWriter.
// Detection is handled by the Management API Tor service; the dataplane
// only writes pcap files to disk.
func NewPcapWriter(cfg PcapWriterConfig) *PcapWriter {
	if cfg.OutputDir == "" {
		cfg.OutputDir = "/var/lib/sentinel/tor_captures"
	}
	if cfg.MaxPacketsPerFile <= 0 {
		cfg.MaxPacketsPerFile = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PcapWriter{
		cfg:     cfg,
		buf:     make([]rawPacket, 0, cfg.MaxPacketsPerFile),
		writeCh: make(chan []rawPacket, 4),
		ctx:     ctx,
		cancel:  cancel,
	}
}

// Start launches the background writer goroutine.
func (w *PcapWriter) Start() error {
	if !w.started.CompareAndSwap(false, true) {
		return fmt.Errorf("pcap writer already started")
	}

	if err := os.MkdirAll(w.cfg.OutputDir, 0o755); err != nil {
		w.started.Store(false)
		return fmt.Errorf("create output dir %s: %w", w.cfg.OutputDir, err)
	}

	w.wg.Add(1)
	go w.writerLoop()

	log.Info().
		Str("output_dir", w.cfg.OutputDir).
		Int("max_packets", w.cfg.MaxPacketsPerFile).
		Msg("tor pcap writer started")
	return nil
}

// Stop flushes any buffered packets and shuts down the background writer.
func (w *PcapWriter) Stop() {
	if !w.started.CompareAndSwap(true, false) {
		return
	}
	w.bufMu.Lock()
	if len(w.buf) > 0 {
		batch := make([]rawPacket, len(w.buf))
		copy(batch, w.buf)
		w.buf = w.buf[:0]
		w.writeCh <- batch
	}
	w.bufMu.Unlock()

	w.cancel()
	close(w.writeCh)
	w.wg.Wait()
	log.Info().Uint64("files_written", w.seq.Load()).Msg("tor pcap writer stopped")
}

// WritePacket copies raw packet data into the buffer. When the buffer
// reaches MaxPacketsPerFile it is handed off to the background writer
// (non-blocking) and a new buffer is started.
//
// Must be fast — called from the capture hot path.
func (w *PcapWriter) WritePacket(data []byte, ts time.Time) {
	if !w.started.Load() {
		return
	}
	pkt := make([]byte, len(data))
	copy(pkt, data)

	w.bufMu.Lock()
	w.buf = append(w.buf, rawPacket{Data: pkt, Timestamp: ts})
	if len(w.buf) >= w.cfg.MaxPacketsPerFile {
		batch := w.buf
		w.buf = make([]rawPacket, 0, w.cfg.MaxPacketsPerFile)
		w.bufMu.Unlock()
		select {
		case w.writeCh <- batch:
		default:
			log.Warn().Msg("pcap writer channel full — dropping batch")
		}
		return
	}
	w.bufMu.Unlock()
}

// writerLoop is the background goroutine that writes pcap files.
func (w *PcapWriter) writerLoop() {
	defer w.wg.Done()
	for {
		select {
		case <-w.ctx.Done():
			for batch := range w.writeCh {
				w.writePcapBatch(batch)
			}
			return
		case batch, ok := <-w.writeCh:
			if !ok {
				return
			}
			w.writePcapBatch(batch)
		}
	}
}

// writePcapBatch writes a batch of packets to a pcap file.
func (w *PcapWriter) writePcapBatch(batch []rawPacket) {
	if len(batch) == 0 {
		return
	}

	seq := w.seq.Add(1)
	ts := time.Now()
	filename := fmt.Sprintf("tor_capture_%s_%06d.pcap",
		ts.Format("20060102T150405"), seq)
	path := filepath.Join(w.cfg.OutputDir, filename)

	if err := writePcapFile(path, batch); err != nil {
		log.Error().Err(err).Str("path", path).Msg("failed to write pcap file")
		return
	}

	log.Info().
		Str("path", path).
		Int("packets", len(batch)).
		Uint64("seq", seq).
		Msg("pcap file written")
}

// ─── pcap file format helpers ────────────────────────────────────────

const (
	pcapMagic      = 0xa1b2c3d4
	pcapVersionMaj = 2
	pcapVersionMin = 4
	pcapSnaplen    = 65535
	pcapNetworkEth = 1 // Ethernet
)

// writePcapFile writes a standard pcap file from a batch of raw packets.
func writePcapFile(path string, packets []rawPacket) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer f.Close()

	// Global header (24 bytes).
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagic)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMaj)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMin)
	binary.LittleEndian.PutUint32(hdr[16:20], pcapSnaplen)
	binary.LittleEndian.PutUint32(hdr[20:24], pcapNetworkEth)
	if _, err := f.Write(hdr); err != nil {
		return fmt.Errorf("write global header: %w", err)
	}

	// Per-packet records.
	pktHdr := make([]byte, 16)
	for _, pkt := range packets {
		ts := pkt.Timestamp
		inclLen := uint32(len(pkt.Data))

		binary.LittleEndian.PutUint32(pktHdr[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(pktHdr[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(pktHdr[8:12], inclLen)
		binary.LittleEndian.PutUint32(pktHdr[12:16], inclLen)

		if _, err := f.Write(pktHdr); err != nil {
			return fmt.Errorf("write packet header: %w", err)
		}
		if _, err := f.Write(pkt.Data); err != nil {
			return fmt.Errorf("write packet data: %w", err)
		}
	}

	return f.Sync()
}
