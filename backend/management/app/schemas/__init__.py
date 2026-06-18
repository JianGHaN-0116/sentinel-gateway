"""
Sentinel Gateway — Pydantic Schemas
Request/Response validation for all API endpoints.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator


# ─── Enums ─────────────────────────────────────────────────────────────

class DeploymentMode(str, Enum):
    bridge = "bridge"
    router = "router"
    mirror = "mirror"


class PolicyMode(str, Enum):
    permissive = "permissive"
    balanced = "balanced"
    strict = "strict"
    audit_only = "audit_only"


class PolicyAction(str, Enum):
    allow = "allow"
    block = "block"
    rate_limit = "rate_limit"
    alert = "alert"
    audit_only = "audit_only"
    redirect = "redirect"
    quarantine = "quarantine"
    require_auth = "require_auth"
    require_approval = "require_approval"


class RiskLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class MatcherType(str, Enum):
    domain = "domain"
    sni = "sni"
    url = "url"
    port = "port"
    ip = "ip"
    l7_payload = "l7_payload"
    l7_dict = "l7_dict"
    ja3 = "ja3"
    ja4 = "ja4"
    quic = "quic"
    cert = "cert"
    behavior = "behavior"
    http_host = "http_host"


class EvidenceType(str, Enum):
    dns = "dns"
    sni = "sni"
    http_host = "http_host"
    url = "url"
    cert = "cert"
    ja3 = "ja3"
    ja4 = "ja4"
    ip = "ip"
    port = "port"
    l7_dict = "l7_dict"
    behavior = "behavior"
    local_rule = "local_rule"
    oaf_rule = "oaf_rule"


class ConfidenceLevel(str, Enum):
    high_confidence = "high_confidence"  # ≥90
    trusted = "trusted"                  # 75-89
    weak = "weak"                        # 60-74
    suspected = "suspected"              # 40-59
    unknown = "unknown"                  # <40


class RuleStatus(str, Enum):
    draft = "draft"
    testing = "testing"
    active = "active"
    disabled = "disabled"


class FeedbackStatus(str, Enum):
    pending = "pending"
    accepted = "accepted"
    rejected = "rejected"
    converted_to_rule = "converted_to_rule"


class SignatureSource(str, Enum):
    oaf_compatible = "oaf_compatible"
    manual = "manual"
    ai_suggested = "ai_suggested"
    feedback = "feedback"


class SensitiveType(str, Enum):
    id_card = "id_card"
    phone = "phone"
    email = "email"
    bank_card = "bank_card"
    password_field = "password_field"
    token = "token"
    ak_sk = "ak_sk"
    private_key = "private_key"
    internal_doc = "internal_doc"
    source_code = "source_code"
    db_export = "db_export"


class CredentialType(str, Enum):
    ai_api_key = "ai_api_key"
    feature_update_key = "feature_update_key"
    webhook_key = "webhook_key"


# ─── Setup Wizard Schemas ──────────────────────────────────────────────

class SetupStatusResponse(BaseModel):
    initialized: bool
    setup_version: Optional[str] = None
    initialized_at: Optional[datetime] = None


class SetupAdminRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=128, pattern=r"^[a-zA-Z0-9_\-]+$")
    password: str = Field(..., min_length=12, max_length=128)
    email: Optional[str] = Field(None, max_length=256)
    phone: Optional[str] = Field(None, max_length=32)
    full_name: Optional[str] = Field(None, max_length=128)
    mfa_enabled: bool = False

    @field_validator("password")
    @classmethod
    def password_must_be_strong(cls, v: str) -> str:
        if not any(c.islower() for c in v):
            raise ValueError("Password must contain at least one lowercase letter")
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        if not any(c in "!@#$%^&*()_+-=[]{}|;:',.<>?/" for c in v):
            raise ValueError("Password must contain at least one special character")
        return v


class SetupNetworkRequest(BaseModel):
    deployment_mode: DeploymentMode
    lan_interface: str = Field(default="", max_length=64)
    wan_interface: str = Field(default="", max_length=64)
    mgmt_interface: Optional[str] = Field(None, max_length=64)
    mirror_interface: Optional[str] = Field(None, max_length=64)
    enable_bridge: bool = False
    enable_nat: bool = False
    enable_dhcp: bool = False
    mtu: int = Field(default=1500, ge=576, le=9216)

    @model_validator(mode="after")
    def validate_interfaces(self) -> "SetupNetworkRequest":
        if self.deployment_mode == DeploymentMode.mirror:
            # Mirror mode: only mirror_interface is required; LAN/WAN are ignored
            if not self.mirror_interface:
                raise ValueError("Mirror interface is required for mirror mode")
        else:
            # Bridge/Router mode: LAN and WAN required
            if not self.lan_interface:
                raise ValueError("LAN interface is required")
            if not self.wan_interface:
                raise ValueError("WAN interface is required")
            if self.lan_interface == self.wan_interface:
                raise ValueError("LAN and WAN interfaces must be different")
            if self.mgmt_interface and self.mgmt_interface in (self.lan_interface, self.wan_interface):
                raise ValueError("Management interface should be separate from LAN/WAN")
        return self


class SetupDatabaseRequest(BaseModel):
    pg_host: str = Field(default="localhost", max_length=256)
    pg_port: int = Field(default=5432, ge=1, le=65535)
    pg_user: str = Field(..., max_length=128)
    pg_password: str = Field(..., max_length=256)
    pg_database: str = Field(default="sentinel_gateway", max_length=128)
    ch_host: str = Field(default="localhost", max_length=256)
    ch_port: int = Field(default=9000, ge=1, le=65535)
    ch_http_port: int = Field(default=8123, ge=1, le=65535)
    ch_user: str = Field(..., max_length=128)
    ch_password: str = Field(..., max_length=256)
    ch_database: str = Field(default="sentinel_events", max_length=128)
    retention_days: int = Field(default=30, ge=1, le=3650)
    raw_payload_enabled: bool = False
    batch_size: int = Field(default=50000, ge=1000, le=500000)
    compression_enabled: bool = True
    partition_by: str = Field(default="day", pattern="^(day|week|month)$")


class SetupFeatureLibraryRequest(BaseModel):
    source_url: Optional[str] = Field(None, max_length=1024)
    update_interval: str = Field(default="weekly", pattern="^(daily|weekly|manual)$")
    auto_update: bool = True
    enable_custom_rules: bool = True
    enable_domain_rules: bool = True
    enable_port_rules: bool = True
    enable_url_rules: bool = True
    enable_sni_rules: bool = True
    enable_l7_rules: bool = True


class SetupAIRequest(BaseModel):
    service_type: str = Field(..., pattern="^(cloud_api|local_model)$")
    api_base_url: Optional[str] = Field(None, max_length=512)
    api_key: Optional[str] = Field(None, max_length=512)
    default_model: str = Field(default="gpt-4o", max_length=128)
    allow_log_summary: bool = False
    allow_sensitive_content: bool = False
    sanitize_before_call: bool = True
    max_context_length: int = Field(default=8192, ge=512, le=128000)


class SetupDLPRequest(BaseModel):
    template: str = Field(
        default="campus",
        pattern="^(personal_privacy|enterprise|campus|dev_lab|audit_loose|strict_block)$",
    )
    enable_default_rules: bool = True


class SetupDefaultPolicyRequest(BaseModel):
    policy_mode: PolicyMode = PolicyMode.balanced


# ─── Auth Schemas ──────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str = Field(..., max_length=128)
    password: str = Field(..., max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshTokenRequest(BaseModel):
    refresh_token: str


# ─── User & Device Schemas ─────────────────────────────────────────────

class NetworkUserResponse(BaseModel):
    id: int
    username: str
    display_name: Optional[str]
    email: Optional[str]
    department: Optional[str]
    role: Optional[str]
    user_group: Optional[str]
    risk_score: int
    risk_level: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class NetworkDeviceResponse(BaseModel):
    id: int
    mac_address: str
    ip_address: Optional[str]
    hostname: Optional[str]
    device_type: Optional[str]
    os_family: Optional[str]
    vendor: Optional[str]
    device_group: Optional[str]
    is_trusted: bool
    is_quarantined: bool
    risk_score: int
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]

    model_config = {"from_attributes": True}


class PaginatedResponse(BaseModel):
    items: list[Any]
    total: int
    page: int
    page_size: int
    total_pages: int


# ─── Policy Schemas ────────────────────────────────────────────────────

class TimeRange(BaseModel):
    days: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4, 5, 6])  # 0=Mon
    start_time: str = Field(default="00:00", pattern=r"^\d{2}:\d{2}$")
    end_time: str = Field(default="23:59", pattern=r"^\d{2}:\d{2}$")


class RiskCondition(BaseModel):
    min_score: int = Field(default=0, ge=0, le=100)
    max_score: int = Field(default=100, ge=0, le=100)
    risk_levels: list[RiskLevel] = Field(default_factory=list)


class DLPCondition(BaseModel):
    sensitive_types: list[SensitiveType] = Field(default_factory=list)
    min_count: int = Field(default=1, ge=1)


class PolicyRuleCreate(BaseModel):
    name: str = Field(..., max_length=256)
    description: Optional[str] = Field(None, max_length=2048)
    priority: int = Field(default=100, ge=1, le=9999)
    user_group: Optional[str] = Field(None, max_length=128)
    device_group: Optional[str] = Field(None, max_length=128)
    src_ip: Optional[str] = Field(None, max_length=256)
    dst_domain: Optional[str] = Field(None, max_length=512)
    dst_ip: Optional[str] = Field(None, max_length=256)
    app_category: Optional[str] = Field(None, max_length=128)
    app_id: Optional[str] = Field(None, max_length=128)
    time_range: Optional[TimeRange] = None
    risk_condition: Optional[RiskCondition] = None
    dlp_condition: Optional[DLPCondition] = None
    action: PolicyAction
    action_params: Optional[dict] = None
    policy_set_id: int

    model_config = {"from_attributes": True}


class PolicyRuleResponse(PolicyRuleCreate):
    id: int
    enabled: bool
    created_by: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class PolicySetCreate(BaseModel):
    name: str = Field(..., max_length=256)
    description: Optional[str] = Field(None, max_length=2048)
    priority: int = Field(default=100, ge=1, le=9999)
    mode: PolicyMode = PolicyMode.balanced


class PolicySetResponse(PolicySetCreate):
    id: int
    is_default: bool
    enabled: bool
    created_at: datetime
    updated_at: datetime
    rules: list[PolicyRuleResponse] = Field(default_factory=list)

    model_config = {"from_attributes": True}


# ─── App Schemas ───────────────────────────────────────────────────────

class AppSignatureResponse(BaseModel):
    id: int
    app_id: str
    app_name: Optional[str]
    category: Optional[str]
    matcher_type: str
    matcher_value: str
    risk_level: str
    feature_version: Optional[str]
    enabled: bool

    model_config = {"from_attributes": True}


class CustomAppCreate(BaseModel):
    app_id: str = Field(..., max_length=128)
    app_name: str = Field(..., max_length=256)
    category: str = Field(..., max_length=128)
    risk_level: RiskLevel = RiskLevel.medium
    matchers: list[dict]


class CustomAppResponse(CustomAppCreate):
    id: int
    created_by: str
    enabled: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class FeatureUploadResponse(BaseModel):
    source_id: int
    version: str
    signature_count: int
    compiled_at: Optional[datetime]
    status: str


# ─── DLP Schemas ───────────────────────────────────────────────────────

class DLPRuleCreate(BaseModel):
    name: str = Field(..., max_length=256)
    rule_group_id: Optional[int] = None
    rule_type: str = Field(..., pattern="^(regex|keyword|file_type|file_hash|key_pattern|behavior|semantic)$")
    pattern: Optional[str] = Field(None, max_length=4096)
    keywords: Optional[list[str]] = None
    file_extensions: Optional[list[str]] = None
    file_mime_types: Optional[list[str]] = None
    sensitive_type: SensitiveType
    risk_level: RiskLevel = RiskLevel.high
    action: PolicyAction = PolicyAction.block
    masking_pattern: Optional[str] = Field(None, max_length=128)


class DLPRuleResponse(DLPRuleCreate):
    id: int
    enabled: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DLPEventResponse(BaseModel):
    timestamp: datetime
    trace_id: str
    user_id: Optional[str]
    device_id: Optional[str]
    src_ip: str
    dst_ip: Optional[str]
    dst_domain: Optional[str]
    app_id: Optional[str]
    file_name: Optional[str]
    file_type: Optional[str]
    sensitive_type: str
    sensitive_count: int
    risk_level: str
    action: str
    evidence_hash: Optional[str]
    masked_excerpt: Optional[str]


# ─── Event / Log Schemas ───────────────────────────────────────────────

class FlowLogResponse(BaseModel):
    timestamp: datetime
    trace_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_up: int
    bytes_down: int
    packets_up: int
    packets_down: int
    duration_ms: int
    user_id: Optional[str]
    device_id: Optional[str]
    app_id: Optional[str]
    app_category: Optional[str]
    risk_score: int
    action: str


class DNSLogResponse(BaseModel):
    timestamp: datetime
    trace_id: str
    src_ip: str
    user_id: Optional[str]
    device_id: Optional[str]
    query: str
    qtype: str
    answer: Optional[str]
    app_id: Optional[str]
    risk_level: str
    action: str


class TLSLogResponse(BaseModel):
    timestamp: datetime
    trace_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    sni: Optional[str]
    ja3: Optional[str]
    ja4: Optional[str]
    alpn: Optional[str]
    cert_subject: Optional[str]
    cert_issuer: Optional[str]
    app_id: Optional[str]
    app_category: Optional[str]
    action: str


class PolicyHitLogResponse(BaseModel):
    timestamp: datetime
    trace_id: str
    policy_id: int
    policy_name: str
    src_ip: str
    user_id: Optional[str]
    device_id: Optional[str]
    app_id: Optional[str]
    app_category: Optional[str]
    risk_score: int
    action: str
    reason: Optional[str]


# ─── AI Schemas ────────────────────────────────────────────────────────

class AIPolicyGenerateRequest(BaseModel):
    natural_language: str = Field(..., min_length=10, max_length=4096)


class AIPolicyGenerateResponse(BaseModel):
    draft_rules: list[dict]
    explanation: str
    confidence: float = Field(ge=0.0, le=1.0)


class AIExplainEventRequest(BaseModel):
    event_description: str = Field(..., max_length=8192)
    event_type: str = Field(..., pattern="^(dlp|risk|policy_hit|anomaly)$")


class AIExplainEventResponse(BaseModel):
    risk_analysis: str
    suggestions: list[str]
    root_causes: list[str]


class AIReportRequest(BaseModel):
    report_type: str = Field(..., pattern="^(daily|weekly|monthly|custom)$")
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None


# ─── Dashboard Schemas ─────────────────────────────────────────────────

class DashboardMetrics(BaseModel):
    current_throughput_mbps: float
    active_users: int
    active_devices: int
    blocks_today: int
    dlp_hits_today: int
    high_risk_events_today: int
    total_flows_today: int


class AppRanking(BaseModel):
    app_id: str
    app_name: str
    category: str
    flow_count: int
    total_bytes: int
    confidence: int = 0


class UserRiskRanking(BaseModel):
    user_id: str
    username: str
    risk_score: int
    risk_level: str
    alerts_count: int


# ─── System Schemas ────────────────────────────────────────────────────

class NetworkInterfaceResponse(BaseModel):
    id: int
    name: str
    mac_address: Optional[str]
    role: str
    ip_address: Optional[str]
    netmask: Optional[str]
    gateway: Optional[str]
    mtu: int
    speed_mbps: Optional[int]
    enabled: bool
    link_up: Optional[bool] = None
    rx_bytes: Optional[int] = None
    tx_bytes: Optional[int] = None

    model_config = {"from_attributes": True}


class ApiCredentialResponse(BaseModel):
    id: int
    provider: str
    credential_type: str
    key_fingerprint: Optional[str]
    enabled: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ApiCredentialCreate(BaseModel):
    provider: str = Field(..., max_length=128)
    credential_type: CredentialType
    api_key: str = Field(..., max_length=1024)


class AuditLogResponse(BaseModel):
    id: int
    actor: str
    action: str
    resource_type: Optional[str]
    resource_id: Optional[str]
    detail: Optional[dict]
    client_ip: Optional[str]
    success: bool
    created_at: datetime

    model_config = {"from_attributes": True}


# ─── Post-Upgrade: App Identification Schemas ───────────────────────────

class FeaturePackageResponse(BaseModel):
    id: int
    package_name: str
    package_hash: str
    version: Optional[str]
    uploaded_by: Optional[str]
    uploaded_at: datetime
    status: str
    parse_error: Optional[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class RawSignatureResponse(BaseModel):
    id: int
    package_id: int
    raw_app_id: Optional[str]
    raw_app_name: Optional[str]
    raw_class_id: Optional[str]
    raw_class_name: Optional[str]
    proto: Optional[str]
    dport: Optional[str]
    host_url: Optional[str]
    dict_pattern: Optional[str]
    parse_status: str

    model_config = {"from_attributes": True}


class NormalizedSignatureResponse(BaseModel):
    id: int
    source: str
    app_id: str
    app_name: Optional[str]
    app_category: Optional[str]
    matcher_type: str
    matcher_value: str
    protocol: Optional[str]
    dst_port_min: Optional[int]
    dst_port_max: Optional[int]
    weight: int
    confidence_base: int
    enabled: bool
    feature_version: Optional[str]

    model_config = {"from_attributes": True}


class CompiledVersionResponse(BaseModel):
    id: int
    version: str
    feature_package_id: Optional[int]
    signature_count: int
    domain_rule_count: int
    sni_rule_count: int
    url_rule_count: int
    l7_rule_count: int
    ip_rule_count: int
    port_rule_count: int
    checksum: Optional[str]
    status: str
    created_at: datetime
    activated_at: Optional[datetime]

    model_config = {"from_attributes": True}


class MisclassificationFeedbackCreate(BaseModel):
    event_time: datetime
    flow_id: Optional[str] = Field(None, max_length=128)
    original_app_id: Optional[str] = Field(None, max_length=128)
    original_app_name: Optional[str] = Field(None, max_length=256)
    original_category: Optional[str] = Field(None, max_length=128)
    original_confidence: Optional[int] = Field(None, ge=0, le=100)
    corrected_app_id: Optional[str] = Field(None, max_length=128)
    corrected_app_name: Optional[str] = Field(None, max_length=256)
    corrected_category: Optional[str] = Field(None, max_length=128)
    feedback_reason: Optional[str] = Field(None, max_length=4096)


class MisclassificationFeedbackResponse(MisclassificationFeedbackCreate):
    id: int
    feedback_user: Optional[str]
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class LocalRuleCreate(BaseModel):
    rule_name: str = Field(..., max_length=256)
    app_id: str = Field(..., max_length=128)
    app_name: str = Field(..., max_length=256)
    category: str = Field(..., max_length=128)
    matcher_type: MatcherType
    matcher_value: str = Field(..., max_length=4096)
    protocol: Optional[str] = Field(None, max_length=16)
    dst_port: Optional[str] = Field(None, max_length=64)
    confidence_boost: int = Field(default=30, ge=0, le=50)
    source: SignatureSource = SignatureSource.manual


class LocalRuleResponse(LocalRuleCreate):
    id: int
    status: str
    hit_count: int
    false_positive_count: int
    precision_estimate: Optional[float]
    created_by: Optional[str]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class RuleTestRequest(BaseModel):
    """Request for testing rules against simulated traffic metadata."""
    domain: Optional[str] = Field(None, max_length=512)
    sni: Optional[str] = Field(None, max_length=512)
    url: Optional[str] = Field(None, max_length=2048)
    dst_ip: Optional[str] = Field(None, max_length=64)
    dst_port: Optional[int] = Field(None, ge=1, le=65535)
    protocol: str = Field(default="tcp", pattern="^(tcp|udp)$")
    payload_hex: Optional[str] = Field(None, max_length=4096)
    ja3: Optional[str] = Field(None, max_length=128)
    ja4: Optional[str] = Field(None, max_length=128)


class RuleTestResponse(BaseModel):
    matched_rules: list[dict] = Field(default_factory=list)
    candidate_apps: list[dict] = Field(default_factory=list)
    top_app_id: Optional[str] = None
    top_app_name: Optional[str] = None
    top_confidence: int = 0
    confidence_level: str = "unknown"
    evidence_chain: list[dict] = Field(default_factory=list)
    would_be_blocked: bool = False
    matched_policies: list[dict] = Field(default_factory=list)


class FeatureSetupConfigResponse(BaseModel):
    id: int
    feature_source_type: str
    feature_format: str
    feature_url: Optional[str]
    auto_update: bool
    update_interval: str
    enable_local_calibration: bool
    enable_ai_rule_suggestion: bool
    low_confidence_threshold: int
    block_confidence_threshold: int

    model_config = {"from_attributes": True}


class FeatureSetupConfigUpdate(BaseModel):
    feature_source_type: Optional[str] = Field(None, max_length=64)
    feature_format: Optional[str] = Field(None, max_length=64)
    auto_update: Optional[bool] = None
    update_interval: Optional[str] = Field(None, pattern="^(daily|weekly|manual)$")
    enable_local_calibration: Optional[bool] = None
    enable_ai_rule_suggestion: Optional[bool] = None
    low_confidence_threshold: Optional[int] = Field(None, ge=0, le=100)
    block_confidence_threshold: Optional[int] = Field(None, ge=0, le=100)


class AppIdentificationLogResponse(BaseModel):
    timestamp: datetime
    flow_id: Optional[str]
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    app_id: Optional[str]
    app_name: Optional[str]
    app_category: Optional[str]
    confidence: int
    dns_domain: Optional[str]
    sni: Optional[str]
    http_host: Optional[str]
    ja3: Optional[str]
    ja4: Optional[str]
    evidence_chain: Optional[str]
    action: str
    reason: Optional[str]


# ─── Common Response ───────────────────────────────────────────────────

class MessageResponse(BaseModel):
    message: str
    detail: Optional[str] = None


class ErrorResponse(BaseModel):
    error: str
    error_code: str
    detail: Optional[str] = None


# ─── VPN / Proxy Detection Schemas ────────────────────────────────────

class VPNFlowEventResponse(BaseModel):
    event_time: str
    trace_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    user_id: str
    device_id: str
    app_id: str
    bytes_up: int
    bytes_down: int
    packets_up: int
    packets_down: int
    duration_ms: int
    vpn_probability: float
    vpn_prediction: int
    vpn_type: str
    threshold: float


class VPNStatsResponse(BaseModel):
    total_flows_today: int = 0
    vpn_detected_today: int = 0
    vpn_rate: float = 0.0
    top_vpn_types: list[dict] = []
    top_vpn_users: list[dict] = []
    top_vpn_remote_ips: list[dict] = []


class VPNRemoteIPProfile(BaseModel):
    remote_ip: str
    vpn_flow_count: int
    unique_users: int
    vpn_types: list[str]
    avg_probability: float
    total_bytes_up: int
    total_bytes_down: int
    asn: Optional[str] = None
    country: Optional[str] = None
    cloud_vendor: Optional[str] = None
    risk_score: Optional[float] = None
    labels: list[str] = []


class VPNPolicyResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    vpn_types: Optional[dict] = None
    confidence_threshold: float = 0.5
    action: str = "alert"
    enabled: bool = True
    priority: int = 100
    created_at: Optional[str] = None


class VPNDetectRequest(BaseModel):
    threshold: float = Field(default=0.5, ge=0.1, le=0.99)
    lookback_minutes: int = Field(default=5, ge=1, le=60)


class VPNDetectResponse(BaseModel):
    total: int
    vpn_count: int
    nonvpn_count: int
    errors: int


# ─── Tor Detection Schemas ──────────────────────────────────────────

class TorStatsResponse(BaseModel):
    total_pcaps_today: int = 0
    total_sessions_today: int = 0
    tor_detected_today: int = 0
    tor_rate: float = 0.0


class TorDetectRequest(BaseModel):
    pass  # No params needed — scans configured pcap directory


class TorDetectResponse(BaseModel):
    pcap_path: str = ""
    total_sessions: int = 0
    tor_sessions: int = 0
    normal_sessions: int = 0
    elapsed_ms: float = 0.0
    error: Optional[str] = None
