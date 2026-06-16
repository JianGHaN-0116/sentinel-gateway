"""
Sentinel Gateway — Application & Policy Models
App signatures, feature sources, policy sets, rules, DLP rules.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import PGBase


# ─── App Feature Sources ───────────────────────────────────────────────

class AppFeatureSource(PGBase):
    __tablename__ = "app_feature_sources"
    __table_args__ = {"comment": "应用识别特征库来源"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # url, local_file, manual_upload
    source_url: Mapped[Optional[str]] = mapped_column(String(1024))
    credential_id: Mapped[Optional[int]] = mapped_column(Integer)
    update_interval: Mapped[str] = mapped_column(
        String(16), default="weekly"
    )  # daily, weekly, manual
    auto_update: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── App Feature Versions ──────────────────────────────────────────────

class AppFeatureVersion(PGBase):
    __tablename__ = "app_feature_versions"
    __table_args__ = {"comment": "应用特征库版本历史"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_count: Mapped[int] = mapped_column(Integer, default=0)
    file_hash: Mapped[Optional[str]] = mapped_column(String(128))
    raw_content: Mapped[Optional[str]] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    compiled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── App Signatures ────────────────────────────────────────────────────

class AppSignature(PGBase):
    __tablename__ = "app_signatures"
    __table_args__ = {"comment": "应用识别特征规则"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    app_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    app_name: Mapped[Optional[str]] = mapped_column(String(256))
    category: Mapped[Optional[str]] = mapped_column(String(128), index=True)
    sub_category: Mapped[Optional[str]] = mapped_column(String(128))
    matcher_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # domain, sni, url, port, ip, l7_payload, ja3, ja4, quic, behavior
    matcher_value: Mapped[str] = mapped_column(Text, nullable=False)
    matcher_meta: Mapped[Optional[dict]] = mapped_column(JSON)
    risk_level: Mapped[str] = mapped_column(
        String(32), default="medium"
    )  # low, medium, high, critical
    feature_version: Mapped[Optional[str]] = mapped_column(String(64))
    source_id: Mapped[Optional[int]] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── App Categories ────────────────────────────────────────────────────

class AppCategory(PGBase):
    __tablename__ = "app_categories"
    __table_args__ = {"comment": "应用分类目录"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    name_cn: Mapped[Optional[str]] = mapped_column(String(128))
    parent_id: Mapped[Optional[int]] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(32), default="medium")
    icon: Mapped[Optional[str]] = mapped_column(String(256))
    description: Mapped[Optional[str]] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Custom Apps ───────────────────────────────────────────────────────

class CustomApp(PGBase):
    __tablename__ = "custom_apps"
    __table_args__ = {"comment": "自定义应用规则"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    app_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    app_name: Mapped[str] = mapped_column(String(256), nullable=False)
    category: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), default="medium")
    matchers: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Policy Sets ───────────────────────────────────────────────────────

class PolicySet(PGBase):
    __tablename__ = "policy_sets"
    __table_args__ = {"comment": "策略集 — 一组策略规则的集合"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    mode: Mapped[str] = mapped_column(
        String(32), default="balanced"
    )  # permissive, balanced, strict, audit_only
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Policy Rules ──────────────────────────────────────────────────────

class PolicyRule(PGBase):
    __tablename__ = "policy_rules"
    __table_args__ = {"comment": "策略规则 — 访问控制核心规则"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    policy_set_id: Mapped[int] = mapped_column(
        BigInteger, nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    # Match conditions
    user_group: Mapped[Optional[str]] = mapped_column(String(128))
    device_group: Mapped[Optional[str]] = mapped_column(String(128))
    src_ip: Mapped[Optional[str]] = mapped_column(String(256))
    dst_domain: Mapped[Optional[str]] = mapped_column(String(512))
    dst_ip: Mapped[Optional[str]] = mapped_column(String(256))
    app_category: Mapped[Optional[str]] = mapped_column(String(128))
    app_id: Mapped[Optional[str]] = mapped_column(String(128))
    time_range: Mapped[Optional[dict]] = mapped_column(JSON)
    risk_condition: Mapped[Optional[dict]] = mapped_column(JSON)
    dlp_condition: Mapped[Optional[dict]] = mapped_column(JSON)
    vpn_condition: Mapped[Optional[dict]] = mapped_column(JSON)  # {"enabled":true, "min_probability":0.7, "vpn_type":"any"}
    # Action
    action: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # allow, block, rate_limit, alert, audit_only, redirect, quarantine, require_auth, require_approval
    action_params: Mapped[Optional[dict]] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── DLP Rules ─────────────────────────────────────────────────────────

class DLPRule(PGBase):
    __tablename__ = "dlp_rules"
    __table_args__ = {"comment": "DLP 数据防泄漏规则"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_group_id: Mapped[Optional[int]] = mapped_column(Integer, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    rule_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # regex, keyword, file_type, file_hash, key_pattern, behavior, semantic
    pattern: Mapped[Optional[str]] = mapped_column(Text)
    keywords: Mapped[Optional[list]] = mapped_column(JSON)
    file_extensions: Mapped[Optional[list]] = mapped_column(JSON)
    file_mime_types: Mapped[Optional[list]] = mapped_column(JSON)
    sensitive_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # id_card, phone, email, bank_card, password, token, ak_sk, private_key, internal_doc, source_code, db_export
    risk_level: Mapped[str] = mapped_column(
        String(32), default="high"
    )  # low, medium, high, critical
    action: Mapped[str] = mapped_column(
        String(64), default="block"
    )  # block, alert, audit_only, quarantine
    masking_pattern: Mapped[Optional[str]] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── DLP Rule Groups ───────────────────────────────────────────────────

class DLPRuleGroup(PGBase):
    __tablename__ = "dlp_rule_groups"
    __table_args__ = {"comment": "DLP 规则组"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    template: Mapped[Optional[str]] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── DLP Policy Templates ──────────────────────────────────────────────

class DLPPolicyTemplate(PGBase):
    __tablename__ = "dlp_policy_templates"
    __table_args__ = {"comment": "DLP 策略模板 — 初始化时可选"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    template_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # personal_privacy, enterprise, campus, dev_lab, audit_loose, strict_block
    rule_config: Mapped[dict] = mapped_column(JSON, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Users & Devices ───────────────────────────────────────────────────

class NetworkUser(PGBase):
    __tablename__ = "network_users"
    __table_args__ = {"comment": "网络用户 — 终端用户身份"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    display_name: Mapped[Optional[str]] = mapped_column(String(256))
    email: Mapped[Optional[str]] = mapped_column(String(256))
    department: Mapped[Optional[str]] = mapped_column(String(256))
    role: Mapped[Optional[str]] = mapped_column(String(128))  # student, teacher, staff, guest
    user_group: Mapped[Optional[str]] = mapped_column(String(128), index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(32), default="low")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


class NetworkDevice(PGBase):
    __tablename__ = "network_devices"
    __table_args__ = {"comment": "网络设备 — 接入终端设备"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))
    hostname: Mapped[Optional[str]] = mapped_column(String(256))
    device_type: Mapped[Optional[str]] = mapped_column(String(64))  # pc, mobile, server, iot, unknown
    os_family: Mapped[Optional[str]] = mapped_column(String(64))
    os_version: Mapped[Optional[str]] = mapped_column(String(64))
    vendor: Mapped[Optional[str]] = mapped_column(String(128))
    device_group: Mapped[Optional[str]] = mapped_column(String(128), index=True)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=False)
    is_quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── User-Device Bindings ──────────────────────────────────────────────

class UserDeviceBinding(PGBase):
    __tablename__ = "user_device_bindings"
    __table_args__ = {"comment": "用户-设备绑定关系"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    binding_type: Mapped[str] = mapped_column(
        String(32), default="auto"
    )  # auto, manual, ad, radius
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    first_bound: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    last_bound: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── System Audit Log ──────────────────────────────────────────────────

class SystemAuditLog(PGBase):
    __tablename__ = "system_audit_log"
    __table_args__ = {"comment": "系统审计日志 — 管理操作全记录"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[Optional[str]] = mapped_column(String(64))
    resource_id: Mapped[Optional[str]] = mapped_column(String(256))
    detail: Mapped[Optional[dict]] = mapped_column(JSON)
    client_ip: Mapped[Optional[str]] = mapped_column(String(64))
    user_agent: Mapped[Optional[str]] = mapped_column(String(512))
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), index=True
    )


# ─── VPN / Proxy Detection Models ─────────────────────────────────────

class VPNPolicy(PGBase):
    __tablename__ = "vpn_policy"
    __table_args__ = {"comment": "VPN/代理识别策略配置"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    vpn_types: Mapped[Optional[dict]] = mapped_column(JSON)  # e.g. {"openvpn":true, "wireguard":true}
    confidence_threshold: Mapped[float] = mapped_column(default=0.5)
    action: Mapped[str] = mapped_column(String(32), default="alert")  # log, alert, block, rate_limit
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    created_by: Mapped[Optional[str]] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


class VPNRemoteIPLabel(PGBase):
    __tablename__ = "vpn_remote_ip_label"
    __table_args__ = {"comment": "远端 IP 手动标注 (VPN 节点黑/白/灰名单)"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    remote_ip: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    label: Mapped[str] = mapped_column(String(32), nullable=False)  # vpn, proxy, normal, unknown
    vpn_type: Mapped[Optional[str]] = mapped_column(String(64))  # openvpn, trojan, etc.
    asn: Mapped[Optional[str]] = mapped_column(String(32))
    country: Mapped[Optional[str]] = mapped_column(String(8))
    cloud_vendor: Mapped[Optional[str]] = mapped_column(String(64))
    risk_score: Mapped[Optional[float]] = mapped_column(default=0.0)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    labeled_by: Mapped[Optional[str]] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


class VPNDetectionThreshold(PGBase):
    __tablename__ = "vpn_detection_threshold"
    __table_args__ = {"comment": "VPN 检测阈值配置"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    threshold: Mapped[float] = mapped_column(default=0.5)
    description: Mapped[Optional[str]] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
