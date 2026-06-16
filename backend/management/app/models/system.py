"""
Sentinel Gateway — PostgreSQL ORM Models
All configuration, policy, user, and system state tables.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import PGBase


# ─── System Initialization State ───────────────────────────────────────

class SystemInitState(PGBase):
    __tablename__ = "system_init_state"
    __table_args__ = {"comment": "系统初始化状态 — 首次部署向导追踪"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    initialized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    initialized_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    initialized_by: Mapped[Optional[str]] = mapped_column(String(128))
    setup_version: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Admin Users ───────────────────────────────────────────────────────

class AdminUser(PGBase):
    __tablename__ = "admin_users"
    __table_args__ = {"comment": "管理员用户表"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(256))
    phone: Mapped[Optional[str]] = mapped_column(String(32))
    full_name: Mapped[Optional[str]] = mapped_column(String(128))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(256))
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_login_ip: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Admin Auth Methods ────────────────────────────────────────────────

class AdminAuthMethod(PGBase):
    __tablename__ = "admin_auth_methods"
    __table_args__ = {"comment": "管理员认证方式"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    admin_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    method_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # password, mfa_totp, webauthn
    method_data: Mapped[Optional[dict]] = mapped_column(JSON)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Network Interfaces ────────────────────────────────────────────────

class NetworkInterface(PGBase):
    __tablename__ = "network_interfaces"
    __table_args__ = {"comment": "网卡配置表"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unassigned"
    )  # lan, wan, mgmt, mirror, unassigned
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))
    netmask: Mapped[Optional[str]] = mapped_column(String(64))
    gateway: Mapped[Optional[str]] = mapped_column(String(64))
    mtu: Mapped[int] = mapped_column(Integer, default=1500)
    speed_mbps: Mapped[Optional[int]] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Network Roles ─────────────────────────────────────────────────────

class NetworkRole(PGBase):
    __tablename__ = "network_roles"
    __table_args__ = {"comment": "网络角色绑定 — 部署模式与网卡角色映射"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    interface_id: Mapped[int] = mapped_column(Integer, nullable=False)
    deployment_mode: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # bridge, router, mirror
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    bridge_name: Mapped[Optional[str]] = mapped_column(String(32))
    nat_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    dhcp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Runtime Network State ─────────────────────────────────────────────

class NetworkRuntimeState(PGBase):
    __tablename__ = "network_runtime_state"
    __table_args__ = {"comment": "网卡运行时状态"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    interface_id: Mapped[int] = mapped_column(Integer, nullable=False)
    link_up: Mapped[bool] = mapped_column(Boolean, default=False)
    speed_mbps: Mapped[Optional[int]] = mapped_column(Integer)
    duplex: Mapped[Optional[str]] = mapped_column(String(16))
    rx_bytes: Mapped[int] = mapped_column(Integer, default=0)
    tx_bytes: Mapped[int] = mapped_column(Integer, default=0)
    rx_packets: Mapped[int] = mapped_column(Integer, default=0)
    tx_packets: Mapped[int] = mapped_column(Integer, default=0)
    rx_errors: Mapped[int] = mapped_column(Integer, default=0)
    tx_errors: Mapped[int] = mapped_column(Integer, default=0)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Database Configuration ────────────────────────────────────────────

class DatabaseConfig(PGBase):
    __tablename__ = "database_config"
    __table_args__ = {"comment": "数据库连接配置"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    db_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # postgresql, clickhouse, redis
    host: Mapped[str] = mapped_column(String(256), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    encrypted_password: Mapped[str] = mapped_column(Text, nullable=False)
    database_name: Mapped[str] = mapped_column(String(128), nullable=False)
    extra_params: Mapped[Optional[dict]] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Retention Policy ──────────────────────────────────────────────────

class RetentionPolicy(PGBase):
    __tablename__ = "retention_policy"
    __table_args__ = {"comment": "日志保留策略"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    data_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # flow_logs, dns_logs, tls_logs, dlp_events, audit_logs
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    partition_by: Mapped[str] = mapped_column(String(16), default="day")  # day, week, month
    compression_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    raw_payload_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    batch_size: Mapped[int] = mapped_column(Integer, default=50000)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── API Credentials ───────────────────────────────────────────────────

class ApiCredential(PGBase):
    __tablename__ = "api_credentials"
    __table_args__ = {"comment": "API 密钥加密存储"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # ai_api_key, feature_update_key, webhook_key
    encrypted_value: Mapped[str] = mapped_column(Text, nullable=False)
    key_fingerprint: Mapped[Optional[str]] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── AI Provider Config ────────────────────────────────────────────────

class AIProviderConfig(PGBase):
    __tablename__ = "ai_provider_config"
    __table_args__ = {"comment": "AI 服务商配置"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    service_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # cloud_api, local_model
    api_base_url: Mapped[Optional[str]] = mapped_column(String(512))
    credential_id: Mapped[int] = mapped_column(Integer, nullable=False)
    default_model: Mapped[str] = mapped_column(String(128), nullable=False)
    allow_log_summary: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_sensitive_content: Mapped[bool] = mapped_column(Boolean, default=False)
    sanitize_before_call: Mapped[bool] = mapped_column(Boolean, default=True)
    max_context_length: Mapped[int] = mapped_column(Integer, default=8192)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── AI Prompt Templates ───────────────────────────────────────────────

class AIPromptTemplate(PGBase):
    __tablename__ = "ai_prompt_templates"
    __table_args__ = {"comment": "AI 提示词模板"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    purpose: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # policy_generation, event_explanation, report, risk_summary
    system_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    user_prompt_template: Mapped[str] = mapped_column(Text, nullable=False)
    output_schema: Mapped[Optional[dict]] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── AI Call Audit Log ─────────────────────────────────────────────────

class AICallAuditLog(PGBase):
    __tablename__ = "ai_call_audit_log"
    __table_args__ = {"comment": "AI 调用审计日志"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider_id: Mapped[int] = mapped_column(Integer, nullable=False)
    prompt_template_id: Mapped[Optional[int]] = mapped_column(Integer)
    called_by: Mapped[str] = mapped_column(String(128), nullable=False)
    purpose: Mapped[str] = mapped_column(String(64), nullable=False)
    input_summary: Mapped[str] = mapped_column(Text, nullable=False)
    output_summary: Mapped[str] = mapped_column(Text)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
