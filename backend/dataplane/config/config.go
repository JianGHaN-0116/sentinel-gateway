// Package config provides configuration loading for the data plane.
// Supports YAML files, environment variables, and CLI overrides.
package config

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/viper"
)

// Config is the root data plane configuration.
type Config struct {
	DeploymentMode string            `mapstructure:"deployment_mode"`
	Capture        CaptureConfig    `mapstructure:"capture"`
	FlowTable      FlowTableConfig  `mapstructure:"flow_table"`
	Classifier     ClassifierConfig `mapstructure:"classifier"`
	Policy         PolicyConfig     `mapstructure:"policy"`
	DLP            DLPConfig        `mapstructure:"dlp"`
	Risk           RiskConfig       `mapstructure:"risk"`
	Output         OutputConfig     `mapstructure:"output"`
	ClickHouse     ClickHouseConfig `mapstructure:"clickhouse"`
	PostgreSQL     PostgreSQLConfig `mapstructure:"postgresql"`
	Management     ManagementConfig `mapstructure:"management"`
	Performance    PerformanceConfig `mapstructure:"performance"`
	Tor            TorConfig        `mapstructure:"tor"`
}

// CaptureConfig configures the packet capture engine.
type CaptureConfig struct {
	Mode           string `mapstructure:"mode"`            // af_xdp, af_packet, dpdk, pcap
	LANInterface   string `mapstructure:"lan_interface"`   // Internal network
	WANInterface   string `mapstructure:"wan_interface"`   // External network
	MgmtInterface  string `mapstructure:"mgmt_interface"`  // Management
	MirrorInterface string `mapstructure:"mirror_interface"` // Mirror port
	NumQueues      int    `mapstructure:"num_queues"`      // RSS queue count
	BatchSize      int    `mapstructure:"batch_size"`      // Packets per batch
	MTU            int    `mapstructure:"mtu"`             // Maximum transmission unit
	Promiscuous    bool   `mapstructure:"promiscuous"`     // Promiscuous mode
	ZeroCopy       bool   `mapstructure:"zero_copy"`       // AF_XDP zero-copy mode
	PcapPath       string `mapstructure:"pcap_path"`       // PCAP file path (pcap mode)
	PcapLoop       bool   `mapstructure:"pcap_loop"`       // Loop PCAP replay
	PcapSpeed      float64 `mapstructure:"pcap_speed"`     // PCAP replay speed multiplier
}

// FlowTableConfig configures the flow tracking table.
type FlowTableConfig struct {
	MaxEntries      int `mapstructure:"max_entries"`       // Maximum concurrent flows
	TimeoutSeconds  int `mapstructure:"timeout_seconds"`   // Flow idle timeout
	CleanupInterval int `mapstructure:"cleanup_interval"`  // Cleanup interval in seconds
	HashSize        int `mapstructure:"hash_size"`         // Hash table bucket count
}

// ClassifierConfig configures the application identification engine.
type ClassifierConfig struct {
	CacheSize             int  `mapstructure:"cache_size"`              // Classification result cache
	EnableDNS             bool `mapstructure:"enable_dns"`              // DNS-based classification
	EnableSNI             bool `mapstructure:"enable_sni"`              // TLS SNI-based classification
	EnableJA3             bool `mapstructure:"enable_ja3"`              // JA3/JA4 fingerprinting
	EnableL7Payload       bool `mapstructure:"enable_l7_payload"`       // L7 payload inspection
	EnableQUIC            bool `mapstructure:"enable_quic"`             // QUIC protocol detection
	MaxPayloadLength      int  `mapstructure:"max_payload_length"`      // Max payload to inspect
	BlockConfidenceThreshold int `mapstructure:"block_confidence_threshold"` // Min confidence to block (default 85)
	LowConfidenceThreshold   int `mapstructure:"low_confidence_threshold"`   // Below this = unknown (default 40)
	EnableLocalCalibration   bool `mapstructure:"enable_local_calibration"`  // Enable local rule calibration
}

// PolicyConfig configures the policy enforcement engine.
type PolicyConfig struct {
	CacheRefreshInterval int `mapstructure:"cache_refresh_interval"` // Seconds between reloads
	MaxRules             int `mapstructure:"max_rules"`              // Maximum rules to load
}

// DLPConfig configures the Data Loss Prevention detector.
type DLPConfig struct {
	Enabled           bool `mapstructure:"enabled"`
	MaxPayloadScan    int  `mapstructure:"max_payload_scan"`    // Max bytes to scan per flow
	ConcurrentScanners int `mapstructure:"concurrent_scanners"` // Parallel DLP workers
}

// RiskConfig configures the zero-trust risk scoring engine.
type RiskConfig struct {
	Enabled          bool `mapstructure:"enabled"`
	ScoreThreshold   int  `mapstructure:"score_threshold"`    // Minimum score to alert
	HistoryWindowSec int  `mapstructure:"history_window_sec"` // Window for behavioral analysis
}

// OutputConfig configures the async output pipeline.
type OutputConfig struct {
	BatchSize     int           `mapstructure:"batch_size"`     // Records per batch write
	FlushInterval time.Duration `mapstructure:"flush_interval"` // Max time between flushes
	BufferSize    int           `mapstructure:"buffer_size"`    // Channel buffer capacity
	Workers       int           `mapstructure:"workers"`        // Output worker goroutines
}

// ClickHouseConfig configures the ClickHouse connection.
type ClickHouseConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	Database string `mapstructure:"database"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
}

// PostgreSQLConfig configures the PostgreSQL connection for rule loading.
type PostgreSQLConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	User     string `mapstructure:"user"`
	Password string `mapstructure:"password"`
	Database string `mapstructure:"database"`
	SSLMode  string `mapstructure:"sslmode"`
}

// ManagementConfig configures the gRPC management API.
type ManagementConfig struct {
	SocketPath string `mapstructure:"socket_path"`
}

// PerformanceConfig configures CPU/memory optimizations.
type PerformanceConfig struct {
	CPUBind      bool `mapstructure:"cpu_bind"`      // Pin goroutines to CPUs
	HugePages    bool `mapstructure:"huge_pages"`    // Use huge pages
	PreallocMbuf bool `mapstructure:"prealloc_mbuf"` // Pre-allocate memory buffers
}

// TorConfig configures Tor traffic detection.
type TorConfig struct {
	Enabled           bool   `mapstructure:"enabled"`              // Enable Tor detection pcap capture
	OutputDir         string `mapstructure:"output_dir"`           // Directory for pcap files
	MaxPacketsPerFile int    `mapstructure:"max_packets_per_file"` // Packets per pcap file (default 5000)
}

// Load reads configuration from a YAML file and environment variables.
func Load(path string) (*Config, error) {
	v := viper.New()

	// File config
	if path != "" {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("read config file: %w", err)
		}
	}

	// Environment variable overrides
	v.SetEnvPrefix("SENTINEL_DP")
	v.AutomaticEnv()

	// Set defaults
	setDefaults(v)

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}

	// Override from specific env vars
	if v := os.Getenv("SENTINEL_CH_HOST"); v != "" {
		cfg.ClickHouse.Host = v
	}
	if v := os.Getenv("SENTINEL_CH_PORT"); v != "" {
		fmt.Sscanf(v, "%d", &cfg.ClickHouse.Port)
	}
	if v := os.Getenv("SENTINEL_CH_USER"); v != "" {
		cfg.ClickHouse.Username = v
	}
	if v := os.Getenv("SENTINEL_CH_DB"); v != "" {
		cfg.ClickHouse.Database = v
	}
	if v := os.Getenv("SENTINEL_CH_PASSWORD"); v != "" {
		cfg.ClickHouse.Password = v
	}
	if v := os.Getenv("SENTINEL_PG_HOST"); v != "" {
		cfg.PostgreSQL.Host = v
	}
	if v := os.Getenv("SENTINEL_PG_PORT"); v != "" {
		fmt.Sscanf(v, "%d", &cfg.PostgreSQL.Port)
	}
	if v := os.Getenv("SENTINEL_PG_USER"); v != "" {
		cfg.PostgreSQL.User = v
	}
	if v := os.Getenv("SENTINEL_PG_DB"); v != "" {
		cfg.PostgreSQL.Database = v
	}
	if v := os.Getenv("SENTINEL_PG_PASSWORD"); v != "" {
		cfg.PostgreSQL.Password = v
	}

	return &cfg, cfg.Validate()
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("deployment_mode", "bridge")
	v.SetDefault("capture.mode", "af_xdp")
	v.SetDefault("capture.num_queues", 8)
	v.SetDefault("capture.batch_size", 256)
	v.SetDefault("capture.mtu", 1500)
	v.SetDefault("capture.zero_copy", true)
	v.SetDefault("flow_table.max_entries", 2000000)
	v.SetDefault("flow_table.timeout_seconds", 300)
	v.SetDefault("flow_table.cleanup_interval", 30)
	v.SetDefault("flow_table.hash_size", 4194304)
	v.SetDefault("classifier.cache_size", 500000)
	v.SetDefault("classifier.enable_dns", true)
	v.SetDefault("classifier.enable_sni", true)
	v.SetDefault("classifier.enable_ja3", true)
	v.SetDefault("classifier.enable_l7_payload", true)
	v.SetDefault("classifier.enable_quic", true)
	v.SetDefault("classifier.max_payload_length", 4096)
	v.SetDefault("classifier.block_confidence_threshold", 85)
	v.SetDefault("classifier.low_confidence_threshold", 40)
	v.SetDefault("classifier.enable_local_calibration", true)
	v.SetDefault("policy.cache_refresh_interval", 30)
	v.SetDefault("policy.max_rules", 50000)
	v.SetDefault("dlp.enabled", true)
	v.SetDefault("dlp.max_payload_scan", 65536)
	v.SetDefault("dlp.concurrent_scanners", 4)
	v.SetDefault("risk.enabled", true)
	v.SetDefault("risk.score_threshold", 30)
	v.SetDefault("risk.history_window_sec", 3600)
	v.SetDefault("output.batch_size", 50000)
	v.SetDefault("output.flush_interval", "1s")
	v.SetDefault("output.buffer_size", 1000000)
	v.SetDefault("output.workers", 4)
	v.SetDefault("clickhouse.host", "localhost")
	v.SetDefault("clickhouse.port", 9000)
	v.SetDefault("clickhouse.database", "sentinel_events")
	v.SetDefault("clickhouse.username", "sentinel")
	v.SetDefault("postgresql.host", "localhost")
	v.SetDefault("postgresql.port", 5432)
	v.SetDefault("postgresql.user", "sentinel")
	v.SetDefault("postgresql.database", "sentinel_gateway")
	v.SetDefault("postgresql.sslmode", "disable")
	v.SetDefault("performance.cpu_bind", true)
	v.SetDefault("performance.huge_pages", true)
	v.SetDefault("performance.prealloc_mbuf", true)
	v.SetDefault("tor.enabled", false)
	v.SetDefault("tor.output_dir", "/var/lib/sentinel/tor_captures")
	v.SetDefault("tor.max_packets_per_file", 5000)
}

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	// Interface validation: only required when explicitly configured.
	// Empty interfaces are allowed — they will be loaded from PostgreSQL
	// after connecting to the database (setup wizard populates them).
	if c.Capture.LANInterface != "" || c.Capture.WANInterface != "" {
		if c.Capture.LANInterface == "" && c.DeploymentMode != "mirror" {
			return fmt.Errorf("lan_interface is required for %s mode", c.DeploymentMode)
		}
		if c.Capture.WANInterface == "" && c.DeploymentMode != "mirror" {
			return fmt.Errorf("wan_interface is required for %s mode", c.DeploymentMode)
		}
		if c.Capture.LANInterface == c.Capture.WANInterface && c.DeploymentMode != "mirror" {
			return fmt.Errorf("lan_interface and wan_interface must be different")
		}
	}
	if c.FlowTable.MaxEntries < 1000 {
		return fmt.Errorf("flow_table.max_entries must be at least 1000")
	}
	if c.Output.BatchSize < 100 {
		return fmt.Errorf("output.batch_size must be at least 100")
	}
	return nil
}
