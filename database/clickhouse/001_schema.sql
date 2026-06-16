-- Sentinel Gateway — ClickHouse Database Schema
-- High-throughput log and event storage for 10Gbps data plane.

CREATE DATABASE IF NOT EXISTS sentinel_events;

-- ─── Flow Logs ────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.flow_logs
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    src_ip          String,
    src_port        UInt16,
    dst_ip          String,
    dst_port        UInt16,
    protocol        LowCardinality(String),
    bytes_up        UInt64,
    bytes_down      UInt64,
    packets_up      UInt64,
    packets_down    UInt64,
    duration_ms     UInt64,
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    app_id          String DEFAULT '',
    app_category    String DEFAULT '',
    risk_score      UInt16 DEFAULT 0,
    action          LowCardinality(String) DEFAULT 'allow'
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, dst_ip, app_id)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1,
    storage_policy = 'default';

-- ─── DNS Logs ─────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.dns_logs
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    src_ip          String,
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    query           String,
    qtype           LowCardinality(String),
    answer          String DEFAULT '',
    app_id          String DEFAULT '',
    risk_level      LowCardinality(String) DEFAULT 'low',
    action          LowCardinality(String) DEFAULT 'allow'
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, query)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── TLS Logs ─────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.tls_logs
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    src_ip          String,
    dst_ip          String,
    dst_port        UInt16,
    sni             String DEFAULT '',
    ja3             String DEFAULT '',
    ja4             String DEFAULT '',
    alpn            String DEFAULT '',
    cert_subject    String DEFAULT '',
    cert_issuer     String DEFAULT '',
    app_id          String DEFAULT '',
    app_category    String DEFAULT '',
    action          LowCardinality(String) DEFAULT 'allow'
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, sni)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── HTTP Metadata Logs ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.http_logs
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    src_ip          String,
    dst_ip          String,
    dst_port        UInt16,
    host            String DEFAULT '',
    method          LowCardinality(String),
    uri             String DEFAULT '',
    user_agent      String DEFAULT '',
    content_type    String DEFAULT '',
    status_code     UInt16 DEFAULT 0,
    bytes_up        UInt64 DEFAULT 0,
    bytes_down      UInt64 DEFAULT 0,
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    app_id          String DEFAULT '',
    app_category    String DEFAULT '',
    action          LowCardinality(String) DEFAULT 'allow'
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, host)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── Policy Hit Logs ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.policy_hit_logs
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    policy_id       UInt64,
    policy_name     String,
    src_ip          String,
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    app_id          String DEFAULT '',
    app_category    String DEFAULT '',
    risk_score      UInt16 DEFAULT 0,
    action          LowCardinality(String),
    reason          String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, policy_id, src_ip)
TTL toDateTime(timestamp) + INTERVAL 180 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── DLP Events ───────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.dlp_events
(
    timestamp       DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    src_ip          String,
    dst_ip          String DEFAULT '',
    dst_domain      String DEFAULT '',
    app_id          String DEFAULT '',
    file_name       String DEFAULT '',
    file_type       String DEFAULT '',
    sensitive_type  LowCardinality(String),
    sensitive_count UInt32 DEFAULT 0,
    risk_level      LowCardinality(String),
    action          LowCardinality(String),
    evidence_hash   String DEFAULT '',
    masked_excerpt  String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, user_id, sensitive_type)
TTL toDateTime(timestamp) + INTERVAL 365 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── System Performance Metrics ───────────────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.system_metrics
(
    timestamp           DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    cpu_percent         Float32,
    memory_used_bytes   UInt64,
    memory_total_bytes  UInt64,
    disk_read_bytes     UInt64,
    disk_write_bytes    UInt64,
    network_rx_bytes    UInt64,
    network_tx_bytes    UInt64,
    throughput_mbps     Float32,
    active_flows        UInt32,
    packets_dropped     UInt64,
    policy_cache_hits   UInt64,
    policy_cache_misses UInt64,
    avg_latency_us      Float32
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY timestamp
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── Materialized Views for Dashboard ─────────────────────────────────

-- Hourly traffic aggregation
CREATE MATERIALIZED VIEW IF NOT EXISTS sentinel_events.traffic_hourly_mv
ENGINE = AggregatingMergeTree
PARTITION BY toDate(hour)
ORDER BY hour
TTL hour + INTERVAL 365 DAY
AS SELECT
    toStartOfHour(timestamp) AS hour,
    sumState(bytes_up)       AS bytes_up,
    sumState(bytes_down)     AS bytes_down,
    countState()             AS flow_count,
    uniqState(src_ip)        AS unique_src_ips,
    uniqState(dst_ip)        AS unique_dst_ips,
    uniqState(user_id)       AS unique_users
FROM sentinel_events.flow_logs
GROUP BY hour;

-- Hourly DLP aggregation
CREATE MATERIALIZED VIEW IF NOT EXISTS sentinel_events.dlp_hourly_mv
ENGINE = AggregatingMergeTree
PARTITION BY toDate(hour)
ORDER BY (hour, sensitive_type)
TTL hour + INTERVAL 365 DAY
AS SELECT
    toStartOfHour(timestamp) AS hour,
    sensitive_type,
    countState()             AS event_count,
    uniqState(user_id)       AS unique_users
FROM sentinel_events.dlp_events
GROUP BY hour, sensitive_type;

-- Hourly policy hit aggregation
CREATE MATERIALIZED VIEW IF NOT EXISTS sentinel_events.policy_hits_hourly_mv
ENGINE = AggregatingMergeTree
PARTITION BY toDate(hour)
ORDER BY (hour, action)
TTL hour + INTERVAL 365 DAY
AS SELECT
    toStartOfHour(timestamp) AS hour,
    action,
    countState()             AS hit_count,
    uniqState(policy_id)     AS unique_policies
FROM sentinel_events.policy_hit_logs
GROUP BY hour, action;

-- ─── App Identification Logs (Post-Upgrade) ────────────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.app_identification_logs
(
    timestamp           DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    flow_id             String,
    src_ip              String,
    src_mac             String DEFAULT '',
    user_id             String DEFAULT '',
    device_id           String DEFAULT '',
    dst_ip              String,
    dst_port            UInt16,
    protocol            LowCardinality(String),

    -- Identification result
    app_id              String DEFAULT '',
    app_name            String DEFAULT '',
    app_category        LowCardinality(String),
    confidence          UInt8 DEFAULT 0,

    -- Evidence sources
    dns_domain          String DEFAULT '',
    sni                 String DEFAULT '',
    http_host           String DEFAULT '',
    url_path            String DEFAULT '',
    ja3                 String DEFAULT '',
    ja4                 String DEFAULT '',
    cert_subject        String DEFAULT '',
    cert_issuer         String DEFAULT '',

    -- Matched rules and evidence chain
    matched_rule_ids    Array(String) DEFAULT [],
    matched_evidence    Array(String) DEFAULT [],
    evidence_chain      String DEFAULT '',

    -- Version tracking
    feature_version     String DEFAULT '',
    local_rule_version  String DEFAULT '',

    -- Action
    action              LowCardinality(String) DEFAULT 'allow',
    policy_id           UInt64 DEFAULT 0,
    reason              String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, app_id, confidence)
TTL toDateTime(timestamp) + INTERVAL 180 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── Column Additions (Post-Upgrade) ───────────────────────────────────

-- Add confidence and evidence chain to flow_logs
ALTER TABLE sentinel_events.flow_logs
    ADD COLUMN IF NOT EXISTS app_confidence UInt8 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS evidence_chain String DEFAULT '',
    ADD COLUMN IF NOT EXISTS matched_rule_ids Array(String) DEFAULT [];

-- Add DLP evidence fields
ALTER TABLE sentinel_events.dlp_events
    ADD COLUMN IF NOT EXISTS evidence_hash String DEFAULT '',
    ADD COLUMN IF NOT EXISTS masked_excerpt String DEFAULT '';
