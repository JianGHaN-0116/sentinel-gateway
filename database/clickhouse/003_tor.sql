-- Sentinel Gateway — Tor Detection Schema
-- Migration 003: Tor traffic detection results table
-- Includes session metadata (MAC/IP/port/protocol) for device identification

CREATE TABLE IF NOT EXISTS sentinel_events.tor_detection_event
(
    event_time      DateTime64(3) CODEC(DoubleDelta, ZSTD(3)),
    pcap_path       String,
    session_index   UInt32 DEFAULT 0,
    prediction      UInt8 DEFAULT 0,        -- 0=normal, 1=Tor
    label           LowCardinality(String),  -- 'normal' or 'tor'
    confidence      Float32 DEFAULT 0,       -- model confidence (0.0-1.0)
    -- 会话元数据（用于设备定位）
    src_ip          String DEFAULT '',
    dst_ip          String DEFAULT '',
    src_port        UInt16 DEFAULT 0,
    dst_port        UInt16 DEFAULT 0,
    protocol        LowCardinality(String) DEFAULT '',
    src_mac         String DEFAULT '',
    dst_mac         String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toDate(event_time)
ORDER BY (event_time, pcap_path, session_index)
TTL toDateTime(event_time) + INTERVAL 180 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;
