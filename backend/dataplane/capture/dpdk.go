// Package capture — DPDK high-performance packet capture.
//
// DPDK (Data Plane Development Kit) provides the highest packet processing
// performance by bypassing the kernel entirely. It uses userspace NIC drivers
// (poll-mode drivers / PMDs) with hugepage-backed memory pools.
//
// Architecture:
//
//	┌────────────────────────────────────────────┐
//	│   Userspace (Go via CGO)                   │
//	│  ┌──────────────────────────────────────┐  │
//	│  │  DPDK EAL (Environment Abstraction)  │  │
//	│  │  - Hugepage allocation               │  │
//	│  │  - CPU lcore affinity                │  │
//	│  │  - PCI device binding                │  │
//	│  └──────────────────────────────────────┘  │
//	│  ┌──────────┐  ┌──────────┐  ┌──────────┐ │
//	│  │ RX Queue │  │ RX Queue │  │ RX Queue │ │
//	│  │    0     │  │    1     │  │    N     │ │
//	│  └────┬─────┘  └────┬─────┘  └────┬─────┘ │
//	│       │             │             │        │
//	│  ┌────▼─────────────▼─────────────▼──────┐ │
//	│  │  Packet parsing → PacketInfo → Pipe   │ │
//	│  └───────────────────────────────────────┘ │
//	├────────────────────────────────────────────┤
//	│   Kernel                                    │
//	│   DPDK-compatible NIC (vfio-pci / uio)     │
//	└────────────────────────────────────────────┘
//
// Requirements:
//   - Linux with hugepages configured (hugepagesz=1G / 2M)
//   - DPDK libraries (librte_*) installed on the host
//   - NIC with DPDK-compatible PMD driver
//   - Go with CGO enabled
//
// This implementation provides the framework; actual DPDK integration
// requires the DPDK C libraries at build time.

package capture

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/sentinel-gateway/dataplane/config"
)

// DPDKEngine provides the framework for DPDK-based capture.
// In the current release, this is a placeholder that detects DPDK
// availability and provides clear setup instructions.
type DPDKEngine struct {
	cfg       config.CaptureConfig
	processFn ProcessFunc
	running   atomic.Bool
	stats     CaptureStats
	statsMu   sync.RWMutex
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// newDPDKEngine creates a new DPDK capture engine.
// Returns an error if DPDK prerequisites are not met.
func newDPDKEngine(cfg config.CaptureConfig, processFn ProcessFunc, rawPacketHook func(data []byte, ts time.Time)) (*DPDKEngine, error) {
	e := &DPDKEngine{
		cfg:       cfg,
		processFn: processFn,
	}

	// Check for DPDK prerequisites.
	if err := e.checkPrerequisites(); err != nil {
		return nil, err
	}

	return e, nil
}

// checkPrerequisites verifies the system is ready for DPDK.
func (e *DPDKEngine) checkPrerequisites() error {
	// In a full implementation, this would:
	// 1. Check that hugepages are configured
	// 2. Verify DPDK EAL can be initialized
	// 3. Check that the target NIC is bound to vfio-pci/uio
	// 4. Verify CGO and DPDK libraries are available

	// For now, provide a comprehensive setup guide.
	return fmt.Errorf(`DPDK mode requires additional setup:

  DPDK Quick Start:
  1. Configure hugepages:
     echo 2048 | sudo tee /sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages

  2. Load kernel modules:
     sudo modprobe vfio-pci
     sudo modprobe uio_pci_generic   # or use igb_uio

  3. Bind NIC to DPDK-compatible driver:
     dpdk-devbind.py -b vfio-pci <PCI_ADDRESS>

  4. Set DPDK environment:
     export RTE_SDK=/path/to/dpdk
     export RTE_TARGET=x86_64-native-linuxapp-gcc

  For immediate use, switch to "af_xdp" or "af_packet" capture mode
  which require no additional system configuration.`)
}

// Start initializes DPDK and begins packet capture.
func (e *DPDKEngine) Start(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return fmt.Errorf("already running")
	}

	log.Warn().Msg("DPDK capture mode requires additional system setup; check logs for details")

	// DPDK initialization (full implementation would do):
	// 1. rte_eal_init() — initialize EAL
	// 2. rte_pktmbuf_pool_create() — create mbuf pool
	// 3. rte_eth_dev_configure() — configure device
	// 4. rte_eth_rx_queue_setup() — setup RX queues
	// 5. rte_eth_dev_start() — start device
	// 6. Launch polling lcores

	return fmt.Errorf("DPDK mode not yet active: see checkPrerequisites() for setup instructions")
}

// Stop halts DPDK capture.
func (e *DPDKEngine) Stop() {
	if !e.running.CompareAndSwap(true, false) {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	e.wg.Wait()
}

// Stats returns current capture statistics.
func (e *DPDKEngine) Stats() CaptureStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}
