-- Sentinel Gateway — PostgreSQL Database Schema
-- Production-grade DDL for all configuration and state tables.

-- ─── System Initialization State ──────────────────────────────────────

CREATE TABLE IF NOT EXISTS system_init_state (
    id              SERIAL PRIMARY KEY,
    initialized     BOOLEAN NOT NULL DEFAULT FALSE,
    initialized_at  TIMESTAMPTZ,
    initialized_by  VARCHAR(128),
    setup_version   VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE system_init_state IS '系统初始化状态 — 首次部署向导追踪';

-- ─── Admin Users ──────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS admin_users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(128) NOT NULL UNIQUE,
    password_hash   VARCHAR(256) NOT NULL,
    email           VARCHAR(256),
    phone           VARCHAR(32),
    full_name       VARCHAR(128),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    is_superuser    BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret      VARCHAR(256),
    last_login_at   TIMESTAMPTZ,
    last_login_ip   VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_admin_users_username ON admin_users(username);
COMMENT ON TABLE admin_users IS '管理员用户表';

-- ─── Admin Auth Methods ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS admin_auth_methods (
    id              SERIAL PRIMARY KEY,
    admin_id        INTEGER NOT NULL,
    method_type     VARCHAR(32) NOT NULL,
    method_data     JSONB,
    is_primary      BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_admin_auth_methods_admin ON admin_auth_methods(admin_id);
COMMENT ON TABLE admin_auth_methods IS '管理员认证方式';

-- ─── Network Interfaces ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS network_interfaces (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(64) NOT NULL UNIQUE,
    mac_address     VARCHAR(64),
    role            VARCHAR(32) NOT NULL DEFAULT 'unassigned',
    ip_address      VARCHAR(64),
    netmask         VARCHAR(64),
    gateway         VARCHAR(64),
    mtu             INTEGER NOT NULL DEFAULT 1500,
    speed_mbps      INTEGER,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE network_interfaces IS '网卡配置表';

-- ─── Network Roles ────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS network_roles (
    id              SERIAL PRIMARY KEY,
    interface_id    INTEGER NOT NULL,
    deployment_mode VARCHAR(32) NOT NULL,
    role            VARCHAR(32) NOT NULL,
    bridge_name     VARCHAR(32),
    nat_enabled     BOOLEAN DEFAULT FALSE,
    dhcp_enabled    BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE network_roles IS '网络角色绑定';

-- ─── Network Runtime State ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS network_runtime_state (
    id              SERIAL PRIMARY KEY,
    interface_id    INTEGER NOT NULL,
    link_up         BOOLEAN DEFAULT FALSE,
    speed_mbps      INTEGER,
    duplex          VARCHAR(16),
    rx_bytes        BIGINT DEFAULT 0,
    tx_bytes        BIGINT DEFAULT 0,
    rx_packets      BIGINT DEFAULT 0,
    tx_packets      BIGINT DEFAULT 0,
    rx_errors       BIGINT DEFAULT 0,
    tx_errors       BIGINT DEFAULT 0,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_network_runtime_interface ON network_runtime_state(interface_id);
COMMENT ON TABLE network_runtime_state IS '网卡运行时状态';

-- ─── Database Configuration ───────────────────────────────────────────

CREATE TABLE IF NOT EXISTS database_config (
    id                  SERIAL PRIMARY KEY,
    db_type             VARCHAR(32) NOT NULL,
    host                VARCHAR(256) NOT NULL,
    port                INTEGER NOT NULL,
    username            VARCHAR(128) NOT NULL,
    encrypted_password  TEXT NOT NULL,
    database_name       VARCHAR(128) NOT NULL,
    extra_params        JSONB,
    enabled             BOOLEAN DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE database_config IS '数据库连接配置';

-- ─── Retention Policy ─────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS retention_policy (
    id                  SERIAL PRIMARY KEY,
    data_type           VARCHAR(64) NOT NULL,
    retention_days      INTEGER NOT NULL DEFAULT 30,
    partition_by        VARCHAR(16) NOT NULL DEFAULT 'day',
    compression_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    raw_payload_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    batch_size          INTEGER NOT NULL DEFAULT 50000,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE retention_policy IS '日志保留策略';

-- ─── API Credentials ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS api_credentials (
    id              SERIAL PRIMARY KEY,
    provider        VARCHAR(128) NOT NULL,
    credential_type VARCHAR(64) NOT NULL,
    encrypted_value TEXT NOT NULL,
    key_fingerprint VARCHAR(128),
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE api_credentials IS 'API 密钥加密存储';

-- ─── AI Provider Config ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS ai_provider_config (
    id                      SERIAL PRIMARY KEY,
    provider_name           VARCHAR(128) NOT NULL,
    service_type            VARCHAR(32) NOT NULL,
    api_base_url            VARCHAR(512),
    credential_id           INTEGER NOT NULL,
    default_model           VARCHAR(128) NOT NULL,
    allow_log_summary       BOOLEAN DEFAULT FALSE,
    allow_sensitive_content BOOLEAN DEFAULT FALSE,
    sanitize_before_call    BOOLEAN DEFAULT TRUE,
    max_context_length      INTEGER DEFAULT 8192,
    enabled                 BOOLEAN DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE ai_provider_config IS 'AI 服务商配置';

-- ─── AI Prompt Templates ──────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS ai_prompt_templates (
    id                  SERIAL PRIMARY KEY,
    name                VARCHAR(128) NOT NULL UNIQUE,
    purpose             VARCHAR(64) NOT NULL,
    system_prompt       TEXT NOT NULL,
    user_prompt_template TEXT NOT NULL,
    output_schema       JSONB,
    version             INTEGER DEFAULT 1,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE ai_prompt_templates IS 'AI 提示词模板';

-- ─── AI Call Audit Log ────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS ai_call_audit_log (
    id                  SERIAL PRIMARY KEY,
    provider_id         INTEGER NOT NULL,
    prompt_template_id  INTEGER,
    called_by           VARCHAR(128) NOT NULL,
    purpose             VARCHAR(64) NOT NULL,
    input_summary       TEXT NOT NULL,
    output_summary      TEXT,
    tokens_used         INTEGER DEFAULT 0,
    duration_ms         INTEGER DEFAULT 0,
    success             BOOLEAN DEFAULT TRUE,
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE ai_call_audit_log IS 'AI 调用审计日志';

-- ─── App Feature Sources ──────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_feature_sources (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL,
    source_type     VARCHAR(32) NOT NULL,
    source_url      VARCHAR(1024),
    credential_id   INTEGER,
    update_interval VARCHAR(16) DEFAULT 'weekly',
    auto_update     BOOLEAN DEFAULT TRUE,
    enabled         BOOLEAN DEFAULT TRUE,
    last_updated_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE app_feature_sources IS '应用识别特征库来源';

-- ─── App Feature Versions ─────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_feature_versions (
    id              SERIAL PRIMARY KEY,
    source_id       INTEGER NOT NULL,
    version         VARCHAR(64) NOT NULL,
    signature_count INTEGER DEFAULT 0,
    file_hash       VARCHAR(128),
    raw_content     TEXT,
    is_active       BOOLEAN DEFAULT FALSE,
    compiled_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_feature_versions_source ON app_feature_versions(source_id);
COMMENT ON TABLE app_feature_versions IS '应用特征库版本历史';

-- ─── App Signatures ───────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_signatures (
    id              BIGSERIAL PRIMARY KEY,
    app_id          VARCHAR(128) NOT NULL,
    app_name        VARCHAR(256),
    category        VARCHAR(128),
    sub_category    VARCHAR(128),
    matcher_type    VARCHAR(64) NOT NULL,
    matcher_value   TEXT NOT NULL,
    matcher_meta    JSONB,
    risk_level      VARCHAR(32) DEFAULT 'medium',
    feature_version VARCHAR(64),
    source_id       INTEGER,
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_app_signatures_app_id ON app_signatures(app_id);
CREATE INDEX IF NOT EXISTS idx_app_signatures_category ON app_signatures(category);
COMMENT ON TABLE app_signatures IS '应用识别特征规则';

-- ─── App Categories ───────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_categories (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(128) NOT NULL UNIQUE,
    name_cn         VARCHAR(128),
    parent_id       INTEGER,
    risk_level      VARCHAR(32) DEFAULT 'medium',
    icon            VARCHAR(256),
    description     TEXT,
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE app_categories IS '应用分类目录';

-- ─── Custom Apps ──────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS custom_apps (
    id              SERIAL PRIMARY KEY,
    app_id          VARCHAR(128) NOT NULL UNIQUE,
    app_name        VARCHAR(256) NOT NULL,
    category        VARCHAR(128) NOT NULL,
    risk_level      VARCHAR(32) DEFAULT 'medium',
    matchers        JSONB NOT NULL,
    created_by      VARCHAR(128) NOT NULL,
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE custom_apps IS '自定义应用规则';

-- ─── Policy Sets ──────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS policy_sets (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL,
    description     TEXT,
    priority        INTEGER DEFAULT 100,
    mode            VARCHAR(32) DEFAULT 'balanced',
    is_default      BOOLEAN DEFAULT FALSE,
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE policy_sets IS '策略集';

-- ─── Policy Rules ─────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS policy_rules (
    id              BIGSERIAL PRIMARY KEY,
    policy_set_id   BIGINT NOT NULL,
    name            VARCHAR(256) NOT NULL,
    description     TEXT,
    priority        INTEGER NOT NULL DEFAULT 100,
    user_group      VARCHAR(128),
    device_group    VARCHAR(128),
    src_ip          VARCHAR(256),
    dst_domain      VARCHAR(512),
    dst_ip          VARCHAR(256),
    app_category    VARCHAR(128),
    app_id          VARCHAR(128),
    time_range      JSONB,
    risk_condition  JSONB,
    dlp_condition   JSONB,
    action          VARCHAR(64) NOT NULL,
    action_params   JSONB,
    enabled         BOOLEAN DEFAULT TRUE,
    created_by      VARCHAR(128) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_policy_rules_set ON policy_rules(policy_set_id);
COMMENT ON TABLE policy_rules IS '策略规则';

-- ─── DLP Rules ────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS dlp_rules (
    id              SERIAL PRIMARY KEY,
    rule_group_id   INTEGER,
    name            VARCHAR(256) NOT NULL,
    rule_type       VARCHAR(64) NOT NULL,
    pattern         TEXT,
    keywords        JSONB,
    file_extensions JSONB,
    file_mime_types JSONB,
    sensitive_type  VARCHAR(64) NOT NULL,
    risk_level      VARCHAR(32) DEFAULT 'high',
    action          VARCHAR(64) DEFAULT 'block',
    masking_pattern VARCHAR(128),
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dlp_rules_group ON dlp_rules(rule_group_id);
COMMENT ON TABLE dlp_rules IS 'DLP 数据防泄漏规则';

-- ─── DLP Rule Groups ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS dlp_rule_groups (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL,
    description     TEXT,
    template        VARCHAR(128),
    enabled         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE dlp_rule_groups IS 'DLP 规则组';

-- ─── DLP Policy Templates ─────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS dlp_policy_templates (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL UNIQUE,
    description     TEXT,
    template_type   VARCHAR(64) NOT NULL,
    rule_config     JSONB NOT NULL,
    is_builtin      BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE dlp_policy_templates IS 'DLP 策略模板';

-- ─── Network Users ────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS network_users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(128) NOT NULL,
    display_name    VARCHAR(256),
    email           VARCHAR(256),
    department      VARCHAR(256),
    role            VARCHAR(128),
    user_group      VARCHAR(128),
    risk_score      INTEGER DEFAULT 0,
    risk_level      VARCHAR(32) DEFAULT 'low',
    is_active       BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_network_users_username ON network_users(username);
CREATE INDEX IF NOT EXISTS idx_network_users_group ON network_users(user_group);
COMMENT ON TABLE network_users IS '网络用户';

-- ─── Network Devices ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS network_devices (
    id              SERIAL PRIMARY KEY,
    mac_address     VARCHAR(64) NOT NULL,
    ip_address      VARCHAR(64),
    hostname        VARCHAR(256),
    device_type     VARCHAR(64),
    os_family       VARCHAR(64),
    os_version      VARCHAR(64),
    vendor          VARCHAR(128),
    device_group    VARCHAR(128),
    is_trusted      BOOLEAN DEFAULT FALSE,
    is_quarantined  BOOLEAN DEFAULT FALSE,
    risk_score      INTEGER DEFAULT 0,
    first_seen      TIMESTAMPTZ,
    last_seen       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_network_devices_mac ON network_devices(mac_address);
CREATE INDEX IF NOT EXISTS idx_network_devices_group ON network_devices(device_group);
COMMENT ON TABLE network_devices IS '网络设备';

-- ─── User-Device Bindings ─────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS user_device_bindings (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER NOT NULL,
    device_id       INTEGER NOT NULL,
    binding_type    VARCHAR(32) DEFAULT 'auto',
    is_active       BOOLEAN DEFAULT TRUE,
    first_bound     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_bound      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_device_user ON user_device_bindings(user_id);
CREATE INDEX IF NOT EXISTS idx_user_device_device ON user_device_bindings(device_id);
COMMENT ON TABLE user_device_bindings IS '用户-设备绑定关系';

-- ─── System Audit Log ─────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS system_audit_log (
    id              BIGSERIAL PRIMARY KEY,
    actor           VARCHAR(128) NOT NULL,
    action          VARCHAR(128) NOT NULL,
    resource_type   VARCHAR(64),
    resource_id     VARCHAR(256),
    detail          JSONB,
    client_ip       VARCHAR(64),
    user_agent      VARCHAR(512),
    success         BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON system_audit_log(actor);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON system_audit_log(created_at);
COMMENT ON TABLE system_audit_log IS '系统审计日志';

-- ─── OAF Feature Packages ──────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS oaf_feature_packages (
    id              BIGSERIAL PRIMARY KEY,
    package_name    VARCHAR(256) NOT NULL,
    package_hash    VARCHAR(128) NOT NULL,
    version         VARCHAR(64),
    uploaded_by     VARCHAR(128),
    uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          VARCHAR(32) DEFAULT 'uploaded', -- uploaded / parsed / compiled / active / failed
    parse_error     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE oaf_feature_packages IS 'OAF 兼容特征库包';

-- ─── OAF Raw Signatures ────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS oaf_raw_signatures (
    id              BIGSERIAL PRIMARY KEY,
    package_id      BIGINT NOT NULL,
    raw_app_id      VARCHAR(64),
    raw_app_name    VARCHAR(256),
    raw_class_id    VARCHAR(64),
    raw_class_name  VARCHAR(128),
    proto           VARCHAR(16),
    sport           VARCHAR(64),
    dport           VARCHAR(64),
    host_url        TEXT,
    request_pattern TEXT,
    dict_pattern    TEXT,
    raw_line        TEXT,
    parse_status    VARCHAR(32) DEFAULT 'parsed',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oaf_raw_sig_package ON oaf_raw_signatures(package_id);
COMMENT ON TABLE oaf_raw_signatures IS 'OAF 兼容原始特征规则';

-- ─── App Signatures Normalized ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_signatures_normalized (
    id              BIGSERIAL PRIMARY KEY,
    source          VARCHAR(64) NOT NULL DEFAULT 'oaf_compatible', -- oaf_compatible / manual / ai_suggested / feedback
    source_rule_id  BIGINT,
    app_id          VARCHAR(128) NOT NULL,
    app_name        VARCHAR(256),
    app_category    VARCHAR(128),
    matcher_type    VARCHAR(64) NOT NULL, -- domain / sni / http_host / url / port / l7_dict / quic / ip / ja3 / ja4 / cert / behavior
    matcher_value   TEXT NOT NULL,
    protocol        VARCHAR(16),
    src_port_min    INT,
    src_port_max    INT,
    dst_port_min    INT,
    dst_port_max    INT,
    weight          INT DEFAULT 10,
    confidence_base INT DEFAULT 50,
    enabled         BOOLEAN DEFAULT TRUE,
    feature_version VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sig_norm_app_id ON app_signatures_normalized(app_id);
CREATE INDEX IF NOT EXISTS idx_sig_norm_type ON app_signatures_normalized(matcher_type);
COMMENT ON TABLE app_signatures_normalized IS '标准化应用特征规则（多证据融合内部 IR）';

-- ─── L7 Dict Patterns ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS l7_dict_patterns (
    id              BIGSERIAL PRIMARY KEY,
    signature_id    BIGINT NOT NULL,
    protocol        VARCHAR(16),
    dst_port_min    INT,
    dst_port_max    INT,
    offset_pos      INT,
    byte_value      VARCHAR(8),
    pattern_group   VARCHAR(128),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_l7_dict_sig ON l7_dict_patterns(signature_id);
COMMENT ON TABLE l7_dict_patterns IS 'L7 字典特征（字节偏移量匹配规则）';

-- ─── Compiled Rule Versions ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS compiled_rule_versions (
    id                  BIGSERIAL PRIMARY KEY,
    version             VARCHAR(64) NOT NULL,
    feature_package_id  BIGINT,
    signature_count     INT DEFAULT 0,
    domain_rule_count   INT DEFAULT 0,
    sni_rule_count      INT DEFAULT 0,
    url_rule_count      INT DEFAULT 0,
    l7_rule_count       INT DEFAULT 0,
    ip_rule_count       INT DEFAULT 0,
    port_rule_count     INT DEFAULT 0,
    compiled_path       TEXT,
    checksum            VARCHAR(128),
    status              VARCHAR(32) DEFAULT 'compiling', -- compiling / active / failed / rollback
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at        TIMESTAMPTZ
);

COMMENT ON TABLE compiled_rule_versions IS '编译规则版本管理';

-- ─── App Misclassification Feedback ────────────────────────────────────

CREATE TABLE IF NOT EXISTS app_misclassification_feedback (
    id                  BIGSERIAL PRIMARY KEY,
    event_time          TIMESTAMPTZ NOT NULL,
    flow_id             VARCHAR(128),
    original_app_id     VARCHAR(128),
    original_app_name   VARCHAR(256),
    original_category   VARCHAR(128),
    original_confidence INT,
    corrected_app_id    VARCHAR(128),
    corrected_app_name  VARCHAR(256),
    corrected_category  VARCHAR(128),
    feedback_user       VARCHAR(128),
    feedback_reason     TEXT,
    status              VARCHAR(32) DEFAULT 'pending', -- pending / accepted / rejected / converted_to_rule
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_misclass_status ON app_misclassification_feedback(status);
COMMENT ON TABLE app_misclassification_feedback IS '应用误判反馈';

-- ─── Local App Rules ───────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS local_app_rules (
    id                  BIGSERIAL PRIMARY KEY,
    rule_name           VARCHAR(256),
    app_id              VARCHAR(128),
    app_name            VARCHAR(256),
    category            VARCHAR(128),
    matcher_type        VARCHAR(64),
    matcher_value       TEXT,
    protocol            VARCHAR(16),
    dst_port            VARCHAR(64),
    confidence_boost    INT DEFAULT 30,
    source              VARCHAR(64) DEFAULT 'manual', -- manual / ai_suggested / feedback / imported
    risk_level          VARCHAR(32) DEFAULT 'medium',
    status              VARCHAR(32) DEFAULT 'draft',  -- draft / testing / active / disabled
    hit_count           BIGINT DEFAULT 0,
    false_positive_count BIGINT DEFAULT 0,
    precision_estimate  NUMERIC(5,2),
    created_by          VARCHAR(128),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_local_rules_status ON local_app_rules(status);
CREATE INDEX IF NOT EXISTS idx_local_rules_app_id ON local_app_rules(app_id);
COMMENT ON TABLE local_app_rules IS '本地校准规则';

-- ─── Setup Feature Config ──────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS setup_feature_config (
    id                          BIGSERIAL PRIMARY KEY,
    feature_source_type         VARCHAR(64) DEFAULT 'upload',
    feature_format              VARCHAR(64) DEFAULT 'oaf_compatible',
    feature_url                 TEXT,
    auto_update                 BOOLEAN DEFAULT FALSE,
    update_interval             VARCHAR(64) DEFAULT 'weekly',
    api_key_credential_id       BIGINT,
    enable_local_calibration    BOOLEAN DEFAULT TRUE,
    enable_ai_rule_suggestion   BOOLEAN DEFAULT FALSE,
    low_confidence_threshold    INT DEFAULT 60,
    block_confidence_threshold  INT DEFAULT 85,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE setup_feature_config IS '应用特征库初始化配置';

-- ─── Schema Alterations ────────────────────────────────────────────────

-- Add confidence/evidence/source fields to app_signatures
ALTER TABLE app_signatures
    ADD COLUMN IF NOT EXISTS weight INT DEFAULT 10,
    ADD COLUMN IF NOT EXISTS confidence_base INT DEFAULT 50,
    ADD COLUMN IF NOT EXISTS source VARCHAR(64) DEFAULT 'oaf_compatible',
    ADD COLUMN IF NOT EXISTS source_rule_id BIGINT;

-- Add confidence and evidence condition to policy_rules
ALTER TABLE policy_rules
    ADD COLUMN IF NOT EXISTS min_app_confidence INT DEFAULT 0,
    ADD COLUMN IF NOT EXISTS evidence_condition JSONB;

COMMENT ON COLUMN policy_rules.min_app_confidence IS '最低应用识别置信度阈值（0=不检查）';
COMMENT ON COLUMN policy_rules.evidence_condition IS '证据条件 — 要求特定证据类型必须命中（如 {"required":["sni","dns"]}）';

