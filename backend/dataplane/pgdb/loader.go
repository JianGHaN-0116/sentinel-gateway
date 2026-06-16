// Package pgdb loads rules from PostgreSQL for the data plane.
// This is the bridge between the management API (writes) and the data plane (reads).
package pgdb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"time"

	_ "github.com/lib/pq"

	"github.com/sentinel-gateway/dataplane/classifier"
	"github.com/sentinel-gateway/dataplane/config"
	"github.com/sentinel-gateway/dataplane/dlp"
	"github.com/sentinel-gateway/dataplane/policy"
)

// Loader handles periodic rule loading from PostgreSQL.
type Loader struct {
	db *sql.DB
	cfg config.PostgreSQLConfig
}

// NewLoader creates a new PostgreSQL rule loader.
func NewLoader(cfg config.PostgreSQLConfig) (*Loader, error) {
	dsn := fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database, cfg.SSLMode,
	)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgresql: %w", err)
	}
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("ping postgresql: %w", err)
	}

	return &Loader{db: db, cfg: cfg}, nil
}

// Close closes the database connection.
func (l *Loader) Close() error {
	return l.db.Close()
}

// ─── Policy Rules ───────────────────────────────────────────────────────

// LoadPolicyRules reads all enabled policy rules from PostgreSQL.
func (l *Loader) LoadPolicyRules() ([]*policy.CompiledRule, error) {
	rows, err := l.db.Query(`
		SELECT pr.id, pr.name, pr.priority, pr.action, pr.enabled,
			COALESCE(pr.app_category, '') AS app_category,
			COALESCE(pr.app_id, '') AS app_id,
			COALESCE(pr.src_ip, '') AS src_ip,
			COALESCE(pr.dst_domain, '') AS dst_domain,
			COALESCE(pr.user_group, '') AS user_group,
			COALESCE(pr.device_group, '') AS device_group,
			COALESCE(pr.time_range::text, '') AS time_range,
			COALESCE(pr.risk_condition::text, '') AS risk_condition,
			COALESCE(pr.min_app_confidence, 0) AS min_app_confidence,
			COALESCE(pr.evidence_condition::text, '') AS evidence_condition
		FROM policy_rules pr
		JOIN policy_sets ps ON ps.id = pr.policy_set_id
		WHERE pr.enabled = true AND ps.enabled = true
		ORDER BY pr.priority DESC
		LIMIT $1
	`, 50000)
	if err != nil {
		return nil, fmt.Errorf("query policy_rules: %w", err)
	}
	defer rows.Close()

	var rules []*policy.CompiledRule
	for rows.Next() {
		var (
			id, priority                                    int
			name, action, appCat, appID, srcIP, dstDomain   string
			userGroup, deviceGroup, timeRangeJSON, riskJSON string
			enabled                                         bool
			minAppConfidence                                int
			evidenceConditionJSON                           string
		)
		if err := rows.Scan(&id, &name, &priority, &action, &enabled,
			&appCat, &appID, &srcIP, &dstDomain,
			&userGroup, &deviceGroup,
			&timeRangeJSON, &riskJSON,
			&minAppConfidence, &evidenceConditionJSON); err != nil {
			return nil, fmt.Errorf("scan policy rule: %w", err)
		}

		rule := &policy.CompiledRule{
			ID:               uint64(id),
			Name:             name,
			Priority:         priority,
			Action:           action,
			Enabled:          enabled,
			AppCategory:      appCat,
			AppID:            appID,
			SrcIP:            srcIP,
			DstDomain:        dstDomain,
			UserGroup:        userGroup,
			DeviceGroup:      deviceGroup,
			MinAppConfidence: minAppConfidence,
		}

		// Parse time_range JSON
		if timeRangeJSON != "" {
			var tr struct {
				Days  []int  `json:"days"`
				Start string `json:"start"`
				End   string `json:"end"`
			}
			if err := json.Unmarshal([]byte(timeRangeJSON), &tr); err == nil {
				rule.TimeDays = tr.Days
				rule.TimeStart = tr.Start
				rule.TimeEnd = tr.End
			}
		}

		// Parse risk_condition JSON
		if riskJSON != "" {
			var rc struct {
				MinScore int  `json:"min_score"`
				MaxScore int  `json:"max_score"`
				DLPOnly  bool `json:"dlp_only"`
			}
			if err := json.Unmarshal([]byte(riskJSON), &rc); err == nil {
				rule.MinRiskScore = rc.MinScore
				rule.MaxRiskScore = rc.MaxScore
				rule.DLPTriggered = rc.DLPOnly
			}
		}

		// Parse evidence_condition JSON
		if evidenceConditionJSON != "" {
			var ec struct {
				Required []string `json:"required"`
			}
			if err := json.Unmarshal([]byte(evidenceConditionJSON), &ec); err == nil {
				rule.EvidenceRequired = ec.Required
			}
		}

		rules = append(rules, rule)
	}

	if rules == nil {
		rules = []*policy.CompiledRule{}
	}
	return rules, rows.Err()
}

// ─── DLP Rules ──────────────────────────────────────────────────────────

// LoadDLPRules reads all enabled DLP rules from PostgreSQL.
func (l *Loader) LoadDLPRules() ([]*dlp.CompiledDLPRule, error) {
	rows, err := l.db.Query(`
		SELECT id, name, rule_type,
			COALESCE(pattern, '') AS pattern,
			COALESCE(keywords::text, '[]') AS keywords_json,
			sensitive_type, risk_level, action, enabled
		FROM dlp_rules
		WHERE enabled = true
		ORDER BY id
	`)
	if err != nil {
		return nil, fmt.Errorf("query dlp_rules: %w", err)
	}
	defer rows.Close()

	var rules []*dlp.CompiledDLPRule
	for rows.Next() {
		var (
			id                        int
			name, ruleType, pattern   string
			keywordsJSON              string
			sensitiveType, riskLevel  string
			action                    string
			enabled                   bool
		)
		if err := rows.Scan(&id, &name, &ruleType, &pattern,
			&keywordsJSON, &sensitiveType, &riskLevel, &action, &enabled); err != nil {
			return nil, fmt.Errorf("scan dlp rule: %w", err)
		}

		rule := &dlp.CompiledDLPRule{
			ID:            uint64(id),
			Name:          name,
			RuleType:      ruleType,
			SensitiveType: sensitiveType,
			RiskLevel:     riskLevel,
			Action:        action,
		}

		// Compile regex pattern
		if (ruleType == "regex" || ruleType == "key_pattern") && pattern != "" {
			re, err := regexp.Compile(pattern)
			if err == nil {
				rule.Regex = re
			}
		}

		// Parse keywords JSON array
		if keywordsJSON != "[]" {
			var keywords []string
			if err := json.Unmarshal([]byte(keywordsJSON), &keywords); err == nil {
				for _, kw := range keywords {
					rule.Keywords = append(rule.Keywords, []byte(kw))
				}
			}
		}

		rules = append(rules, rule)
	}

	if rules == nil {
		rules = []*dlp.CompiledDLPRule{}
	}
	return rules, rows.Err()
}

// ─── App Signatures ─────────────────────────────────────────────────────

// LoadAppSignatures reads all enabled app signatures from PostgreSQL.
func (l *Loader) LoadAppSignatures() ([]*classifier.AppSignature, error) {
	rows, err := l.db.Query(`
		SELECT app_id, COALESCE(app_name, app_id) AS app_name,
			COALESCE(category, 'unknown') AS category,
			COALESCE(risk_level, 'medium') AS risk_level,
			matcher_type, matcher_value, 0 AS priority
		FROM app_signatures
		WHERE enabled = true
		ORDER BY app_id
	`)
	if err != nil {
		return nil, fmt.Errorf("query app_signatures: %w", err)
	}
	defer rows.Close()

	var sigs []*classifier.AppSignature
	for rows.Next() {
		var (
			appID, appName, category, riskLevel string
			matcherType, matcherValue           string
			priority                            int
		)
		if err := rows.Scan(&appID, &appName, &category, &riskLevel,
			&matcherType, &matcherValue, &priority); err != nil {
			return nil, fmt.Errorf("scan app signature: %w", err)
		}
		sigs = append(sigs, &classifier.AppSignature{
			AppID:        appID,
			AppName:      appName,
			Category:     category,
			RiskLevel:    riskLevel,
			MatcherType:  matcherType,
			MatcherValue: matcherValue,
			Priority:     priority,
		})
	}

	if sigs == nil {
		sigs = []*classifier.AppSignature{}
	}
	return sigs, rows.Err()
}

// ─── Local App Rules ────────────────────────────────────────────────────

// LoadLocalRules reads all active local calibration rules from PostgreSQL.
func (l *Loader) LoadLocalRules() ([]*classifier.LocalRule, error) {
	rows, err := l.db.Query(`
		SELECT id, COALESCE(rule_name, '') AS rule_name,
			app_id, COALESCE(app_name, '') AS app_name,
			COALESCE(category, 'custom') AS category,
			COALESCE(risk_level, 'medium') AS risk_level,
			matcher_type, matcher_value,
			COALESCE(confidence_boost, 30) AS confidence_boost,
			COALESCE(status, 'draft') AS status
		FROM local_app_rules
		WHERE status IN ('active', 'testing')
		ORDER BY id
	`)
	if err != nil {
		return nil, fmt.Errorf("query local_app_rules: %w", err)
	}
	defer rows.Close()

	var rules []*classifier.LocalRule
	for rows.Next() {
		var (
			id              uint64
			ruleName, appID, appName, category string
			riskLevel, matcherType, matcherValue string
			confBoost       int
			status          string
		)
		if err := rows.Scan(&id, &ruleName, &appID, &appName, &category,
			&riskLevel, &matcherType, &matcherValue, &confBoost, &status); err != nil {
			return nil, fmt.Errorf("scan local_app_rule: %w", err)
		}
		rules = append(rules, &classifier.LocalRule{
			ID:              id,
			RuleName:        ruleName,
			AppID:           appID,
			AppName:         appName,
			Category:        category,
			RiskLevel:       riskLevel,
			MatcherType:     matcherType,
			MatcherValue:    matcherValue,
			ConfidenceBoost: confBoost,
			Status:          status,
		})
	}

	if rules == nil {
		rules = []*classifier.LocalRule{}
	}
	return rules, rows.Err()
}

// ─── Setup Feature Config ───────────────────────────────────────────────

// FeatureSetupConfig holds feature library setup parameters.
type FeatureSetupConfig struct {
	BlockConfidenceThreshold int
	LowConfidenceThreshold   int
	EnableLocalCalibration   bool
	EnableAIRuleSuggestion   bool
}

// LoadFeatureSetup reads the feature library configuration from setup_feature_config.
func (l *Loader) LoadFeatureSetup() (*FeatureSetupConfig, error) {
	var cfg FeatureSetupConfig
	err := l.db.QueryRow(`
		SELECT COALESCE(block_confidence_threshold, 85),
			COALESCE(low_confidence_threshold, 60),
			COALESCE(enable_local_calibration, TRUE),
			COALESCE(enable_ai_rule_suggestion, FALSE)
		FROM setup_feature_config
		ORDER BY id DESC LIMIT 1
	`).Scan(&cfg.BlockConfidenceThreshold, &cfg.LowConfidenceThreshold,
		&cfg.EnableLocalCalibration, &cfg.EnableAIRuleSuggestion)
	if err != nil {
		if err == sql.ErrNoRows {
			return &FeatureSetupConfig{
				BlockConfidenceThreshold: 85,
				LowConfidenceThreshold:   60,
				EnableLocalCalibration:   true,
				EnableAIRuleSuggestion:   false,
			}, nil
		}
		return nil, fmt.Errorf("query setup_feature_config: %w", err)
	}
	return &cfg, nil
}

// Ping checks if the database is reachable.
func (l *Loader) Ping() error {
	return l.db.Ping()
}

// ─── Capture Configuration ──────────────────────────────────────────────

// CaptureConfigFromDB holds capture settings loaded from PostgreSQL.
type CaptureConfigFromDB struct {
	Initialized     bool   // Whether the setup wizard has completed
	DeploymentMode  string // bridge, router, mirror
	CaptureMode     string // af_xdp, af_packet, pcap, dpdk
	LANInterface    string
	WANInterface    string
	MgmtInterface   string
	MirrorInterface string
	MTU             int
}

// LoadCaptureConfig reads network configuration from PostgreSQL.
// It queries system_init_state, network_interfaces, and network_roles
// tables that the Management API's setup wizard populates.
// Returns nil if the system hasn't been initialized yet.
func (l *Loader) LoadCaptureConfig() (*CaptureConfigFromDB, error) {
	// 1. Check if system is initialized.
	var initialized bool
	err := l.db.QueryRow(`SELECT initialized FROM system_init_state ORDER BY id DESC LIMIT 1`).Scan(&initialized)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil // not initialized yet
		}
		return nil, fmt.Errorf("query system_init_state: %w", err)
	}
	if !initialized {
		return nil, nil
	}

	// 2. Read deployment mode from the first network_role.
	var deploymentMode string
	err = l.db.QueryRow(`SELECT deployment_mode FROM network_roles ORDER BY id LIMIT 1`).Scan(&deploymentMode)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil // no roles configured
		}
		return nil, fmt.Errorf("query network_roles: %w", err)
	}

	// 3. Read interface assignments from network_interfaces + network_roles.
	rows, err := l.db.Query(`
		SELECT ni.name, ni.mtu, nr.role
		FROM network_interfaces ni
		JOIN network_roles nr ON nr.interface_id = ni.id
		WHERE nr.deployment_mode = $1 AND ni.enabled = true
	`, deploymentMode)
	if err != nil {
		return nil, fmt.Errorf("query network_interfaces: %w", err)
	}
	defer rows.Close()

	result := &CaptureConfigFromDB{
		Initialized:    true,
		DeploymentMode: deploymentMode,
		MTU:            1500,
	}

	for rows.Next() {
		var name, role string
		var mtu sql.NullInt32
		if err := rows.Scan(&name, &mtu, &role); err != nil {
			return nil, fmt.Errorf("scan network_interface: %w", err)
		}
		if mtu.Valid {
			result.MTU = int(mtu.Int32)
		}
		switch role {
		case "lan":
			result.LANInterface = name
		case "wan":
			result.WANInterface = name
		case "mgmt":
			result.MgmtInterface = name
		case "mirror":
			result.MirrorInterface = name
		}
	}

	// 4. Determine capture mode from deployment mode.
	switch deploymentMode {
	case "mirror":
		// Mirror mode is most portable with AF_PACKET
		result.CaptureMode = "af_packet"
	case "bridge", "router":
		// Bridge/router modes benefit from AF_XDP performance
		result.CaptureMode = "af_xdp"
	default:
		result.CaptureMode = "af_packet"
	}

	return result, nil
}

// UpsertDevice inserts or updates a discovered device in PostgreSQL.
func (l *Loader) UpsertDevice(mac, ip string) error {
	if l == nil || l.db == nil {
		return nil
	}

	// Check if device exists by MAC.
	var id int
	var existingIP string
	err := l.db.QueryRow(
		`SELECT id, COALESCE(ip_address, '') FROM network_devices WHERE mac_address = $1`, mac,
	).Scan(&id, &existingIP)

	if err == sql.ErrNoRows {
		// New device — insert.
		_, err = l.db.Exec(
			`INSERT INTO network_devices (mac_address, ip_address, first_seen, last_seen) VALUES ($1, $2, now(), now())`,
			mac, ip,
		)
		return err
	}
	if err != nil {
		return fmt.Errorf("lookup device: %w", err)
	}

	// Existing device — overwrite IP when the incoming one is valid and better.
	// discoverDevices already picks the highest-quality IP per MAC, so trust it.
	shouldUpdate := ip != "" && isValidDeviceIP(net.ParseIP(ip))
	if !shouldUpdate && existingIP == "" {
		// No incoming valid IP but we have none stored — just touch last_seen.
	} else if shouldUpdate {
		if existingIP != ip {
			_, err = l.db.Exec(
				`UPDATE network_devices SET ip_address = $1, last_seen = now() WHERE id = $2`,
				ip, id,
			)
		} else {
			_, err = l.db.Exec(
				`UPDATE network_devices SET last_seen = now() WHERE id = $1`, id,
			)
		}
	} else {
		_, err = l.db.Exec(
			`UPDATE network_devices SET last_seen = now() WHERE id = $1`, id,
		)
	}
	return err
}

// isValidDeviceIP returns true for unicast addresses suitable for device registration.
// For IPv6, only 2000::/3 global unicast addresses are accepted.
func isValidDeviceIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || (v4[0] == 169 && v4[1] == 254) {
			return false
		}
		return true
	}
	// IPv6: only 2000::/3 global unicast
	return ip[0]&0xE0 == 0x20
}
