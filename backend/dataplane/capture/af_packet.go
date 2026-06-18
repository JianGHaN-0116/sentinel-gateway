// Package capture — AF_PACKET packet capture.
//
// AF_PACKET is the Linux raw socket interface (SOCK_RAW + ETH_P_ALL) for
// capturing all Ethernet frames on a network interface. It's the most
// portable capture method, requiring no special kernel modules beyond
// the standard Linux socket API.
//
// Performance: suitable for up to ~1Gbps of traffic. For higher throughput
// use AF_XDP (which requires kernel 5.4+ with CONFIG_XDP_SOCKETS).
//
// Usage:
//
//	AF_PACKET socket (SOCK_RAW, ETH_P_ALL)
//	    ↓
//	gopacket layer parsing
//	    ↓
//	PacketInfo → ProcessFunc → Pipeline
//
// The engine uses a single socket bound to the desired interface in
// promiscuous mode.

package capture

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/sentinel-gateway/dataplane/config"
)

// afPacketHandle wraps a raw AF_PACKET socket.
type afPacketHandle struct {
	fd       int
	ifindex  int
	snaplen  int
	promisc  bool
	closed   atomic.Bool
	pool     sync.Pool // reuses gopacket decode context
}

// AFPacketEngine implements AF_PACKET capture mode.
type AFPacketEngine struct {
	cfg           config.CaptureConfig
	processFn     ProcessFunc
	rawPacketHook func(data []byte, ts time.Time)
	iface         *net.Interface
	ifindex       int
	handle        *afPacketHandle
	stats         CaptureStats
	statsMu       sync.RWMutex
	running       atomic.Bool
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// newAFPacketEngine creates a new AF_PACKET capture engine.
func newAFPacketEngine(cfg config.CaptureConfig, processFn ProcessFunc, rawPacketHook func(data []byte, ts time.Time)) (*AFPacketEngine, error) {
	ifaceName := cfg.MirrorInterface
	if ifaceName == "" {
		ifaceName = cfg.LANInterface
	}
	if ifaceName == "" {
		return nil, fmt.Errorf("no capture interface configured")
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifaceName, err)
	}

	return &AFPacketEngine{
		cfg:           cfg,
		processFn:     processFn,
		rawPacketHook: rawPacketHook,
		iface:         iface,
		ifindex:       iface.Index,
	}, nil
}

// Start opens the AF_PACKET socket and begins capturing.
func (e *AFPacketEngine) Start(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return fmt.Errorf("already running")
	}

	ctx, e.cancel = context.WithCancel(ctx)

	// 1. Create AF_PACKET socket.
	// ETH_P_ALL (0x0003) captures all Ethernet protocols.
	fd, err := unix.Socket(
		unix.AF_PACKET,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK,
		int(htons(syscall.ETH_P_ALL)),
	)
	if err != nil {
		return fmt.Errorf("socket af_packet: %w", err)
	}

	// 2. Bind to the specific interface.
	ll := unix.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  e.ifindex,
	}
	if err := unix.Bind(fd, &ll); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind to %s: %w", e.iface.Name, err)
	}

	// 3. Enable promiscuous mode if configured.
	if e.cfg.Promiscuous {
		mreq := unix.PacketMreq{
			Ifindex: int32(e.ifindex),
			Type:    unix.PACKET_MR_PROMISC,
		}
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			log.Warn().Err(err).Msg("failed to set promiscuous mode")
		}
	}

	e.handle = &afPacketHandle{
		fd:      fd,
		ifindex: e.ifindex,
		snaplen: e.cfg.MTU,
		promisc: e.cfg.Promiscuous,
		pool: sync.Pool{
			New: func() interface{} {
				buf := make([]byte, e.cfg.MTU+64) // MTU + some headroom
				return &buf
			},
		},
	}

	if e.handle.snaplen < 64 {
		e.handle.snaplen = 1600 // default MTU + overhead
	}

	log.Info().
		Str("iface", e.iface.Name).
		Int("ifindex", e.ifindex).
		Bool("promisc", e.cfg.Promiscuous).
		Msg("AF_PACKET capture started")

	// 4. Start reader goroutine.
	e.wg.Add(1)
	go e.reader(ctx)

	return nil
}

// reader is the main packet capture loop.
func (e *AFPacketEngine) reader(ctx context.Context) {
	defer e.wg.Done()
	defer unix.Close(e.handle.fd)

	buf := make([]byte, 65536) // max ethernet frame size

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Read from AF_PACKET socket.
		n, _, err := unix.Recvfrom(e.handle.fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				// No data available; yield briefly.
				time.Sleep(1 * time.Millisecond)
				continue
			}
			// Check if context was cancelled during the read.
			select {
			case <-ctx.Done():
				return
			default:
			}
			log.Warn().Err(err).Msg("AF_PACKET read error")
			time.Sleep(10 * time.Millisecond)
			continue
		}

		if n < 14 { // minimum Ethernet frame
			continue
		}

		// Parse the raw frame into PacketInfo.
		pkt := parsePacket(buf[:n])
		if pkt == nil {
			continue
		}
		pkt.TotalLen = uint32(n)

		// Feed raw packet to hook (Tor detection pcap writer).
		if e.rawPacketHook != nil {
			e.rawPacketHook(buf[:n], time.Now())
		}

		// Send to pipeline.
		_ = e.processFn(pkt)

		// Update stats.
		e.statsMu.Lock()
		e.stats.PacketsReceived++
		e.stats.BytesReceived += uint64(n)
		e.statsMu.Unlock()
	}
}

// Stop halts AF_PACKET capture.
func (e *AFPacketEngine) Stop() {
	if !e.running.CompareAndSwap(true, false) {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	e.wg.Wait()
}

// Stats returns current capture statistics.
func (e *AFPacketEngine) Stats() CaptureStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}

// ─── AF_PACKET helpers ───────────────────────────────────────────────

// htons converts a 16-bit integer from host to network byte order.
func htons(i uint16) uint16 {
	return (i<<8)&0xff00 | i>>8
}
