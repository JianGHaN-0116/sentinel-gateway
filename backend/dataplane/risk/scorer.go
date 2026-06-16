// Package risk provides zero-trust risk scoring.
// Calculates risk based on user, device, application, time, and behavior.
package risk

import (
	"sync"
	"time"

	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/flow"
)

// Scorer computes zero-trust risk scores for flows.
type Scorer struct {
	cfg        config.RiskConfig
	userHistory sync.Map // user_id → *UserRiskHistory
}

// UserRiskHistory tracks recent risk indicators per user.
type UserRiskHistory struct {
	Violations    []time.Time
	HighRiskFlows int
	DLPHits       int
	LastUpdated   time.Time
}

// NewScorer creates a new risk scorer.
func NewScorer(cfg config.RiskConfig) *Scorer {
	return &Scorer{cfg: cfg}
}

// Calculate computes a risk score (0-100) for a flow.
func (s *Scorer) Calculate(record *flow.FlowRecord, pkt *PacketInfo) int {
	if !s.cfg.Enabled {
		return 0
	}

	score := 0

	// Device risk
	if record.DeviceID == "" {
		score += 20 // Unknown device
	}

	// Application risk
	switch record.AppCategory {
	case "proxy_vpn", "malicious":
		score += 40
	case "online_game", "cloud_drive", "remote_control":
		score += 20
	case "unknown":
		score += 10
	}

	// Time-based risk (non-business hours)
	now := time.Now()
	hour := now.Hour()
	weekday := now.Weekday()
	if weekday == time.Saturday || weekday == time.Sunday {
		if record.AppCategory == "cloud_drive" || record.AppCategory == "remote_control" {
			score += 10
		}
	}
	if hour < 7 || hour > 20 {
		score += 5
	}

	// Volume-based risk
	totalBytes := record.BytesUp.Load() + record.BytesDown.Load()
	if totalBytes > 100*1024*1024 { // >100MB in a flow
		score += 15
	}
	if totalBytes > 1024*1024*1024 { // >1GB
		score += 25
	}

	// Historical risk
	if history := s.getUserHistory(record.UserID); history != nil {
		// Recent violations increase risk
		recentViolations := 0
		windowStart := time.Now().Add(-time.Duration(s.cfg.HistoryWindowSec) * time.Second)
		for _, t := range history.Violations {
			if t.After(windowStart) {
				recentViolations++
			}
		}
		if recentViolations >= 5 {
			score += 20
		} else if recentViolations >= 2 {
			score += 10
		}

		if history.DLPHits >= 3 {
			score += 30
		} else if history.DLPHits >= 1 {
			score += 15
		}
	}

	if score > 100 {
		score = 100
	}
	return score
}

// RecordViolation updates user history when a violation is detected.
func (s *Scorer) RecordViolation(userID string, isDLP bool) {
	if userID == "" {
		return
	}

	val, _ := s.userHistory.LoadOrStore(userID, &UserRiskHistory{})
	history := val.(*UserRiskHistory)
	history.Violations = append(history.Violations, time.Now())
	if isDLP {
		history.DLPHits++
	}
	history.LastUpdated = time.Now()

	// Trim old entries
	cutoff := time.Now().Add(-24 * time.Hour)
	trimmed := history.Violations[:0]
	for _, t := range history.Violations {
		if t.After(cutoff) {
			trimmed = append(trimmed, t)
		}
	}
	history.Violations = trimmed
}

func (s *Scorer) getUserHistory(userID string) *UserRiskHistory {
	if userID == "" {
		return nil
	}
	val, ok := s.userHistory.Load(userID)
	if !ok {
		return nil
	}
	return val.(*UserRiskHistory)
}

// PacketInfo contains per-packet metadata for risk scoring (simplified).
type PacketInfo struct {
	DstPort    uint16
	Payload    []byte
	PayloadLen int
}
