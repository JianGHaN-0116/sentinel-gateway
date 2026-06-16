-- Sentinel Gateway — VPN / Proxy Detection Schema (Post-Upgrade)
-- Migration 002: VPN detection tables and flow_logs column additions

-- ─── VPN fields in flow_logs (carried through from Go dataplane) ────────

ALTER TABLE sentinel_events.flow_logs
    ADD COLUMN IF NOT EXISTS vpn_probability Float64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS vpn_type String DEFAULT '';

-- ─── VPN Flow Events (per-flow detection results) ──────────────────────

CREATE TABLE IF NOT EXISTS sentinel_events.vpn_flow_event
(
    event_time      DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    trace_id        String,
    src_ip          String,
    src_port        UInt16,
    dst_ip          String,
    dst_port        UInt16,
    protocol        LowCardinality(String),
    user_id         String DEFAULT '',
    device_id       String DEFAULT '',
    app_id          String DEFAULT '',
    bytes_up        UInt64 DEFAULT 0,
    bytes_down      UInt64 DEFAULT 0,
    packets_up      UInt64 DEFAULT 0,
    packets_down    UInt64 DEFAULT 0,
    duration_ms     UInt64 DEFAULT 0,
    vpn_probability Float32 DEFAULT 0,
    vpn_prediction  UInt8 DEFAULT 0,
    vpn_type        LowCardinality(String) DEFAULT '',
    threshold       Float32 DEFAULT 0.5,
    model_version   LowCardinality(String) DEFAULT 'three_source_lgbm_v1'
)
ENGINE = MergeTree
PARTITION BY toDate(event_time)
ORDER BY (event_time, user_id, dst_ip, vpn_probability)
TTL toDateTime(event_time) + INTERVAL 180 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- ─── VPN Sessions (aggregated per user/remote-ip/vpn-type) ─────────────

CREATE TABLE IF NOT EXISTS sentinel_events.vpn_session
(
    start_time      DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    end_time        DateTime64(3),
    session_id      String,
    user_id         String DEFAULT '',
    src_ip          String DEFAULT '',
    device_id       String DEFAULT '',
    remote_ip       String,
    remote_port     UInt16 DEFAULT 0,
    protocol        LowCardinality(String),
    vpn_type        LowCardinality(String),
    max_probability Float32 DEFAULT 0,
    avg_probability Float32 DEFAULT 0,
    total_bytes_up  UInt64 DEFAULT 0,
    total_bytes_down UInt64 DEFAULT 0,
    total_packets   UInt64 DEFAULT 0,
    flow_count      UInt32 DEFAULT 1,
    duration_ms     UInt64 DEFAULT 0,
    evidence_summary String DEFAULT '',
    policy_action   LowCardinality(String) DEFAULT 'alert'
)
ENGINE = MergeTree
PARTITION BY toDate(start_time)
ORDER BY (start_time, user_id, remote_ip, vpn_type)
TTL toDateTime(start_time) + INTERVAL 365 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;
