// Package capture — AF_XDP high-performance packet capture.
//
// AF_XDP provides kernel-bypass packet processing via eBPF/XDP.
// The XDP program (xdp_prog.c) redirects packets from the NIC to
// userspace AF_XDP sockets, one per RSS queue.
//
// Architecture:
//
//	┌──────────────────────────────────────────────────┐
//	│   Userspace (Go)                                 │
//	│  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
//	│  │ Queue 0  │  │ Queue 1  │  │ Queue N  │       │
//	│  │ AF_XDP   │  │ AF_XDP   │  │ AF_XDP   │       │
//	│  └────┬─────┘  └────┬─────┘  └────┬─────┘       │
//	│       │             │             │              │
//	│  ┌────▼─────────────▼─────────────▼──────────┐   │
//	│  │           UMEM (shared buffer pool)       │   │
//	│  └───────────────────────────────────────────┘   │
//	├──────────────────────────────────────────────────┤
//	│   Kernel (eBPF)                                  │
//	│  ┌──────────────────────────────────────────┐   │
//	│  │  xsks_map: queue → AF_XDP socket         │   │
//	│  └──────────────────────────────────────────┘   │
//	│  ┌──────────────────────────────────────────┐   │
//	│  │  XDP Program (xdp_prog.o)                │   │
//	│  │  eth → ip → tcp/udp → hash → redirect    │   │
//	│  └──────────────────────────────────────────┘   │
//	└──────────────────────────────────────────────────┘
//
// Requires: Linux 5.4+, CONFIG_XDP_SOCKETS=y

package capture

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/sentinel-gateway/dataplane/config"
)

// ─── XDP / AF_XDP constants ──────────────────────────────────────────

const (
	afXDP          = 44 // AF_XDP socket family
	solXDP         = 283

	xdpOptUmemReg         = 1 // struct xdp_umem_reg
	xdpOptUmemFillRing    = 2 // fill ring size
	xdpOptUmemCompRing    = 3 // completion ring size
	xdpOptRxRing          = 4 // RX ring size
	xdpOptTxRing          = 5 // TX ring size
	xdpOptMmapOffsets     = 6 // struct xdp_mmap_offsets

	xdpMMapOffsetsRx = 0
	xdpMMapOffsetsTx = 0x80000000

	// Default UMEM config
	xskFrameSize      = 2048 // XDP frame size
	xskFrameHeadroom  = 0
	xskRingNEvents    = 256 // Max events per poll
)

// ─── XDP struct types (mirror kernel UAPI) ───────────────────────────

// xdpUmemReg matches struct xdp_umem_reg.
type xdpUmemReg struct {
	Addr      uint64
	Len       uint64
	ChunkSize uint32
	Headroom  uint32
}

// xdpRingOffset matches struct xdp_ring_offset.
type xdpRingOffset struct {
	Producer uint64
	Consumer uint64
	Desc     uint64
	Flags    uint64
}

// xdpMmapOffsets matches struct xdp_mmap_offsets.
type xdpMmapOffsets struct {
	RX xdpRingOffset
	TX xdpRingOffset
	FR xdpRingOffset // fill ring
	CR xdpRingOffset // completion ring
}

// xdpDesc matches struct xdp_desc.
type xdpDesc struct {
	Addr    uint64
	Len     uint32
	Options uint32
}

// sockaddrXDP matches struct sockaddr_xdp.
type sockaddrXDP struct {
	Family       uint16
	Flags        uint16
	IfIndex      uint32
	QueueID      uint32
	SharedUmemFD uint32
}

// ─── UMEM — User Memory Area ─────────────────────────────────────────

// xskUMEM manages a shared memory pool for AF_XDP frames.
type xskUMEM struct {
	area       []byte
	frameSize  uint32
	headroom   uint32
	frameCount uint32
	freeFrames chan uint64 // recyclable frame addresses
	done       chan struct{}
}

// newXSKUMEM allocates a UMEM area backed by anonymous hugepage-friendly mmap.
func newXSKUMEM(frameCount uint32, frameSize uint32, headroom uint32) (*xskUMEM, error) {
	total := int64(frameCount) * int64(frameSize)
	area, err := unix.Mmap(-1, 0, int(total),
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_POPULATE)
	if err != nil {
		return nil, fmt.Errorf("mmap umem: %w", err)
	}

	umem := &xskUMEM{
		area:       area,
		frameSize:  frameSize,
		headroom:   headroom,
		frameCount: frameCount,
		freeFrames: make(chan uint64, frameCount),
		done:       make(chan struct{}),
	}

	// Populate free list with all frame addresses.
	for i := uint32(0); i < frameCount; i++ {
		umem.freeFrames <- uint64(i) * uint64(frameSize)
	}

	return umem, nil
}

// Alloc gets a free frame address, blocking until one is available.
func (u *xskUMEM) Alloc() uint64 {
	return <-u.freeFrames
}

// Free returns a frame address to the pool.
func (u *xskUMEM) Free(addr uint64) {
	select {
	case u.freeFrames <- addr:
	case <-u.done:
	}
}

// Close releases the UMEM memory.
func (u *xskUMEM) Close() {
	close(u.done)
	_ = unix.Munmap(u.area)
}

// ─── AF_XDP Ring ─────────────────────────────────────────────────────

// xskRing wraps a producer/consumer ring shared with the kernel.
type xskRing struct {
	mmap     []byte
	size     uint32
	mask     uint32
	producer *uint32
	consumer *uint32
	descOff  uint64
	descSize int
}

// newXSKRing setups a ring and maps it from the kernel.
func newXSKRing(fd int, sz uint32, mmapOff int64, descBytes int) (*xskRing, error) {
	if sz&(sz-1) != 0 {
		return nil, fmt.Errorf("ring size %d not power of 2", sz)
	}

	r := &xskRing{
		size:     sz,
		mask:     sz - 1,
		descSize: descBytes,
	}

	// mmap: page-aligned header + descriptor array.
	total := int(4096) + int(sz)*descBytes
	mmap, err := unix.Mmap(fd, mmapOff, total,
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap ring: %w", err)
	}
	r.mmap = mmap

	// Producer at offset 0, consumer at offset 4 (both uint32).
	r.producer = (*uint32)(unsafe.Pointer(&mmap[0]))
	r.consumer = (*uint32)(unsafe.Pointer(&mmap[4]))

	return r, nil
}

// setDescOff sets the descriptor array offset within the mmap.
func (r *xskRing) setDescOff(off uint64) {
	r.descOff = off
}

// cachedConsumer returns the current consumer pointer value.
func (r *xskRing) cachedConsumer() uint32 {
	return atomic.LoadUint32(r.consumer)
}

// producerVal returns the current producer pointer value.
func (r *xskRing) producerVal() uint32 {
	return atomic.LoadUint32(r.producer)
}

// rxDesc returns the i'th RX descriptor.
func (r *xskRing) rxDesc(i uint32) *xdpDesc {
	off := r.descOff + uint64(i&r.mask)*uint64(unsafe.Sizeof(xdpDesc{}))
	return (*xdpDesc)(unsafe.Pointer(&r.mmap[off]))
}

// fillAddrAsUint64 accesses the i'th fill ring entry as a uint64 pointer.
func (r *xskRing) fillAddrAsUint64(i uint32) *uint64 {
	off := r.descOff + uint64(i&r.mask)*8
	return (*uint64)(unsafe.Pointer(&r.mmap[off]))
}

// produce advances the producer by n entries.
func (r *xskRing) produce(n uint32) {
	atomic.StoreUint32(r.producer, atomic.LoadUint32(r.producer)+n)
}

// release advances the consumer by n entries.
func (r *xskRing) release(n uint32) {
	atomic.StoreUint32(r.consumer, atomic.LoadUint32(r.consumer)+n)
}

// Close unmaps the ring.
func (r *xskRing) Close() {
	_ = unix.Munmap(r.mmap)
}

// ─── AF_XDP Socket Handle (per-queue) ────────────────────────────────

// afXDPHandle wraps one AF_XDP socket bound to an RSS queue.
type afXDPHandle struct {
	fd      int
	ifindex int
	queueID int
	umem    *xskUMEM
	rx      *xskRing
	fill    *xskRing
	comp    *xskRing
	closed  atomic.Bool
	wg      sync.WaitGroup
	frCount uint32 // fill ring frames
}

// newAFXDPHandle creates, binds, and initializes one AF_XDP socket.
func newAFXDPHandle(ifindex int, queueID int, umem *xskUMEM, frCnt uint32) (*afXDPHandle, error) {
	fd, err := unix.Socket(afXDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket af_xdp: %w", err)
	}
	h := &afXDPHandle{
		fd:      fd,
		ifindex: ifindex,
		queueID: queueID,
		umem:    umem,
		frCount: frCnt,
	}

	// Cleanup on error.
	defer func() {
		if err != nil {
			unix.Close(fd)
		}
	}()

	// 1. Register UMEM.
	reg := xdpUmemReg{
		Addr:      uint64(uintptr(unsafe.Pointer(&umem.area[0]))),
		Len:       uint64(len(umem.area)),
		ChunkSize: umem.frameSize,
		Headroom:  umem.headroom,
	}
	if err := xdpSetSockOpt(fd, xdpOptUmemReg, unsafe.Pointer(&reg), unsafe.Sizeof(reg)); err != nil {
		return nil, fmt.Errorf("umem reg: %w", err)
	}

	// 2. Ring sizes.
	if err := xdpSetSockOptInt(fd, xdpOptUmemFillRing, int(frCnt)); err != nil {
		return nil, fmt.Errorf("fill ring size: %w", err)
	}
	compSz := frCnt / 4
	if compSz < 64 {
		compSz = 64
	}
	if err := xdpSetSockOptInt(fd, xdpOptUmemCompRing, int(compSz)); err != nil {
		return nil, fmt.Errorf("comp ring size: %w", err)
	}
	if err := xdpSetSockOptInt(fd, xdpOptRxRing, int(frCnt)); err != nil {
		return nil, fmt.Errorf("rx ring size: %w", err)
	}

	// 3. Query mmap offsets.
	var mmapOff xdpMmapOffsets
	if err := xdpGetSockOpt(fd, xdpOptMmapOffsets, unsafe.Pointer(&mmapOff), unsafe.Sizeof(mmapOff)); err != nil {
		return nil, fmt.Errorf("mmap offsets: %w", err)
	}

	// 4. Map rings.
	// Fill ring: mmap using the FR descriptor offset from mmapOff.
	rx, err := newXSKRing(fd, frCnt, 0, 16) // RX desc = 16 bytes
	if err != nil {
		return nil, fmt.Errorf("rx ring: %w", err)
	}
	rx.setDescOff(mmapOff.RX.Desc)
	h.rx = rx

	fill, err := newXSKRing(fd, frCnt, 0, 8) // fill desc = 8 bytes (uint64)
	if err != nil {
		rx.Close()
		return nil, fmt.Errorf("fill ring: %w", err)
	}
	fill.setDescOff(mmapOff.FR.Desc)
	h.fill = fill

	comp, err := newXSKRing(fd, compSz, 0, 8)
	if err != nil {
		rx.Close()
		fill.Close()
		return nil, fmt.Errorf("comp ring: %w", err)
	}
	comp.setDescOff(mmapOff.CR.Desc)
	h.comp = comp

	// 5. Bind to interface + queue.
	xsa := sockaddrXDP{
		Family:  afXDP,
		IfIndex: uint32(ifindex),
		QueueID: uint32(queueID),
	}
	if _, _, errno := unix.Syscall(unix.SYS_BIND, uintptr(fd),
		uintptr(unsafe.Pointer(&xsa)), uintptr(unsafe.Sizeof(xsa))); errno != 0 {
		rx.Close()
		fill.Close()
		comp.Close()
		return nil, fmt.Errorf("bind queue %d: %w", queueID, errno)
	}

	// 6. Fill the fill ring with initial frame addresses.
	var batch uint32 = frCnt
	for i := uint32(0); i < batch; i++ {
		select {
		case addr := <-umem.freeFrames:
			*fill.fillAddrAsUint64(i) = addr
		default:
			break
		}
	}
	fill.produce(batch)

	return h, nil
}

// Close tears down the handle.
func (h *afXDPHandle) Close() {
	h.closed.Store(true)
	h.wg.Wait()
	if h.rx != nil {
		h.rx.Close()
	}
	if h.fill != nil {
		h.fill.Close()
	}
	if h.comp != nil {
		h.comp.Close()
	}
	if h.fd > 0 {
		unix.Close(h.fd)
	}
}

// ─── AF_XDP Engine ───────────────────────────────────────────────────

// AFXDPEngine implements AF_XDP capture.
type AFXDPEngine struct {
	cfg           config.CaptureConfig
	processFn     ProcessFunc
	rawPacketHook func(data []byte, ts time.Time)
	iface         *net.Interface
	ifindex       int
	coll          *ebpf.Collection
	xdpLink       link.Link
	handles       []*afXDPHandle
	xsksMap       *ebpf.Map
	umem          *xskUMEM
	stats         CaptureStats
	statsMu       sync.RWMutex
	running       atomic.Bool
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// newAFXDPEngine creates a new AF_XDP engine.
func newAFXDPEngine(cfg config.CaptureConfig, processFn ProcessFunc, rawPacketHook func(data []byte, ts time.Time)) (*AFXDPEngine, error) {
	ifaceName := cfg.MirrorInterface
	if ifaceName == "" {
		ifaceName = cfg.LANInterface
	}
	if ifaceName == "" && cfg.Mode == "af_xdp" {
		return nil, fmt.Errorf("af_xdp requires a capture interface (set mirror_interface or lan_interface)")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifaceName, err)
	}

	return &AFXDPEngine{
		cfg:           cfg,
		processFn:     processFn,
		rawPacketHook: rawPacketHook,
		iface:         iface,
		ifindex:       iface.Index,
	}, nil
}

// Start loads XDP program, creates AF_XDP sockets, begins polling.
func (e *AFXDPEngine) Start(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return fmt.Errorf("already running")
	}
	ctx, e.cancel = context.WithCancel(ctx)

	// 1. Find XDP object file.
	xdpPath := findXDPObj()
	if xdpPath == "" {
		return fmt.Errorf("xdp_prog.o not found (expected in /var/lib/sentinel/, capture/, or ./)")
	}
	log.Info().Str("path", xdpPath).Msg("loading XDP program")

	// 2. Load eBPF collection from compiled .o file.
	spec, err := ebpf.LoadCollectionSpec(xdpPath)
	if err != nil {
		return fmt.Errorf("load xdp spec: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load xdp collection: %w", err)
	}
	e.coll = coll

	// 3. Get maps and program.
	xskMap, ok := coll.Maps["xsks_map"]
	if !ok {
		return fmt.Errorf("xsks_map not found in XDP program")
	}
	e.xsksMap = xskMap

	xdpProg, ok := coll.Programs["sentinel_xdp"]
	if !ok {
		return fmt.Errorf("sentinel_xdp not found")
	}

	// 4. Attach XDP to interface.
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   xdpProg,
		Interface: e.ifindex,
	})
	if err != nil {
		return fmt.Errorf("attach xdp to %s: %w", e.iface.Name, err)
	}
	e.xdpLink = l
	log.Info().Str("iface", e.iface.Name).Msg("XDP program attached")

	// 5. Create UMEM and sockets.
	numQueues := e.cfg.NumQueues
	if numQueues < 1 || numQueues > 16 {
		numQueues = 1
	}

	frCnt := uint32(xskRingNEvents * 4)
	if frCnt < 1024 {
		frCnt = 1024
	}

	umem, err := newXSKUMEM(frCnt, xskFrameSize, xskFrameHeadroom)
	if err != nil {
		return fmt.Errorf("create umem: %w", err)
	}
	e.umem = umem

	for i := 0; i < numQueues; i++ {
		h, err := newAFXDPHandle(e.ifindex, i, umem, frCnt/uint32(numQueues))
		if err != nil {
			return fmt.Errorf("af_xdp queue %d: %w", i, err)
		}
		e.handles = append(e.handles, h)

		key := uint32(i)
		if err := xskMap.Put(&key, uint32(h.fd)); err != nil {
			return fmt.Errorf("xsks_map queue=%d: %w", i, err)
		}
	}
	log.Info().Int("queues", numQueues).Msg("AF_XDP sockets ready")

	// 6. Start poll goroutines.
	for i, h := range e.handles {
		e.wg.Add(1)
		go e.pollWorker(ctx, h, i)
	}

	return nil
}

// pollWorker reads packets from one AF_XDP socket.
func (e *AFXDPEngine) pollWorker(ctx context.Context, h *afXDPHandle, queueID int) {
	defer e.wg.Done()
	log.Debug().Int("queue", queueID).Msg("AF_XDP poll started")

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Check RX ring.
		idxRx := h.rx.cachedConsumer()
		maxRx := h.rx.producerVal()
		nRx := maxRx - idxRx

		if nRx == 0 {
			time.Sleep(10 * time.Microsecond)
			continue
		}
		if nRx > xskRingNEvents {
			nRx = xskRingNEvents
		}

		for i := uint32(0); i < nRx; i++ {
			desc := h.rx.rxDesc(idxRx + i)
			if desc.Len == 0 || desc.Len > xskFrameSize {
				continue
			}

			// Read frame from UMEM.
			frameAddr := desc.Addr
			umemBase := uint64(uintptr(unsafe.Pointer(&e.umem.area[0])))
			if frameAddr < umemBase {
				continue
			}
			off := frameAddr - umemBase
			if int(off+uint64(desc.Len)) > len(e.umem.area) {
				continue
			}
			data := e.umem.area[off : off+uint64(desc.Len)]

			pkt := parsePacket(data)
			if pkt != nil {
				pkt.TotalLen = desc.Len

				// Feed raw packet to hook (Tor detection pcap writer).
				if e.rawPacketHook != nil {
					e.rawPacketHook(data, time.Now())
				}

				_ = e.processFn(pkt)

				e.statsMu.Lock()
				e.stats.PacketsReceived++
				e.stats.BytesReceived += uint64(desc.Len)
				e.statsMu.Unlock()
			}

			// Return frame to free list.
			e.umem.Free(frameAddr)
		}
		h.rx.release(nRx)

		// Refill fill ring.
		for i := uint32(0); i < nRx; i++ {
			select {
			case addr := <-e.umem.freeFrames:
				idx := h.fill.cachedConsumer() + (h.fill.producerVal() - h.fill.cachedConsumer())
				if idx&h.fill.mask < h.fill.size {
					*h.fill.fillAddrAsUint64(idx & h.fill.mask) = addr
				} else {
					e.umem.Free(addr)
				}
			default:
				goto filled
			}
		}
	filled:
		h.fill.produce(nRx)
	}
}

// Stop tears down the engine.
func (e *AFXDPEngine) Stop() {
	if !e.running.CompareAndSwap(true, false) {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	e.wg.Wait()
	for _, h := range e.handles {
		h.Close()
	}
	if e.umem != nil {
		e.umem.Close()
	}
	if e.xdpLink != nil {
		e.xdpLink.Close()
	}
	if e.coll != nil {
		e.coll.Close()
	}
}

// Stats returns capture statistics.
func (e *AFXDPEngine) Stats() CaptureStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}

// findXDPObj locates the compiled XDP object file.
func findXDPObj() string {
	paths := []string{
		"/var/lib/sentinel/xdp_prog.o",
		"capture/xdp_prog.o",
		"./capture/xdp_prog.o",
		"/etc/sentinel/xdp_prog.o",
	}
	// Relative to the executable.
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		paths = append(paths, dir+"/xdp_prog.o")
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	return ""
}

// ─── Raw XDP syscall helpers ─────────────────────────────────────────

// xdpSetSockOpt sets a struct-valued XDP socket option.
func xdpSetSockOpt(fd, opt int, ptr unsafe.Pointer, sz uintptr) error {
	_, _, errno := unix.Syscall6(
		unix.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(solXDP),
		uintptr(opt),
		uintptr(ptr),
		sz,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("setsockopt xdp opt=%d: %w", opt, errno)
	}
	return nil
}

// xdpSetSockOptInt sets an integer XDP socket option.
func xdpSetSockOptInt(fd, opt, val int) error {
	return unix.SetsockoptInt(fd, solXDP, opt, val)
}

// xdpGetSockOpt gets a struct-valued XDP socket option.
func xdpGetSockOpt(fd, opt int, ptr unsafe.Pointer, sz uintptr) error {
	lenp := uint32(sz)
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(solXDP),
		uintptr(opt),
		uintptr(ptr),
		uintptr(unsafe.Pointer(&lenp)),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("getsockopt xdp opt=%d: %w", opt, errno)
	}
	return nil
}

// Suppress unused import warnings for packages only used indirectly.
var _ = math.MaxFloat64
var _ = atomic.StoreUint64
