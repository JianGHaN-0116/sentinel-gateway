"""
Sentinel Gateway — App Identification Models (Post-Upgrade)
OAF feature packages, raw/normalized signatures, L7 dict patterns,
compiled rule versions, misclassification feedback, local rules, setup config.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Integer,
    Numeric,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import PGBase


# ─── OAF Feature Packages ───────────────────────────────────────────────

class OafFeaturePackage(PGBase):
    __tablename__ = "oaf_feature_packages"
    __table_args__ = {"comment": "OAF 兼容特征库包"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    package_name: Mapped[str] = mapped_column(String(256), nullable=False)
    package_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[Optional[str]] = mapped_column(String(64))
    uploaded_by: Mapped[Optional[str]] = mapped_column(String(128))
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    status: Mapped[str] = mapped_column(
        String(32), default="uploaded"
    )  # uploaded / parsed / compiled / active / failed
    parse_error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── OAF Raw Signatures ─────────────────────────────────────────────────

class OafRawSignature(PGBase):
    __tablename__ = "oaf_raw_signatures"
    __table_args__ = {"comment": "OAF 兼容原始特征规则"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    package_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    raw_app_id: Mapped[Optional[str]] = mapped_column(String(64))
    raw_app_name: Mapped[Optional[str]] = mapped_column(String(256))
    raw_class_id: Mapped[Optional[str]] = mapped_column(String(64))
    raw_class_name: Mapped[Optional[str]] = mapped_column(String(128))
    proto: Mapped[Optional[str]] = mapped_column(String(16))
    sport: Mapped[Optional[str]] = mapped_column(String(64))
    dport: Mapped[Optional[str]] = mapped_column(String(64))
    host_url: Mapped[Optional[str]] = mapped_column(Text)
    request_pattern: Mapped[Optional[str]] = mapped_column(Text)
    dict_pattern: Mapped[Optional[str]] = mapped_column(Text)
    raw_line: Mapped[Optional[str]] = mapped_column(Text)
    parse_status: Mapped[str] = mapped_column(String(32), default="parsed")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── App Signatures Normalized ──────────────────────────────────────────

class AppSignatureNormalized(PGBase):
    __tablename__ = "app_signatures_normalized"
    __table_args__ = {"comment": "标准化应用特征规则（多证据融合内部 IR）"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="oaf_compatible"
    )  # oaf_compatible / manual / ai_suggested / feedback
    source_rule_id: Mapped[Optional[int]] = mapped_column(BigInteger)
    app_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    app_name: Mapped[Optional[str]] = mapped_column(String(256))
    app_category: Mapped[Optional[str]] = mapped_column(String(128))
    matcher_type: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )  # domain / sni / http_host / url / port / l7_dict / quic / ip / ja3 / ja4 / cert / behavior
    matcher_value: Mapped[str] = mapped_column(Text, nullable=False)
    protocol: Mapped[Optional[str]] = mapped_column(String(16))
    src_port_min: Mapped[Optional[int]] = mapped_column(Integer)
    src_port_max: Mapped[Optional[int]] = mapped_column(Integer)
    dst_port_min: Mapped[Optional[int]] = mapped_column(Integer)
    dst_port_max: Mapped[Optional[int]] = mapped_column(Integer)
    weight: Mapped[int] = mapped_column(Integer, default=10)
    confidence_base: Mapped[int] = mapped_column(Integer, default=50)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    feature_version: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── L7 Dict Patterns ───────────────────────────────────────────────────

class L7DictPattern(PGBase):
    __tablename__ = "l7_dict_patterns"
    __table_args__ = {"comment": "L7 字典特征（字节偏移量匹配规则）"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    signature_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(16))
    dst_port_min: Mapped[Optional[int]] = mapped_column(Integer)
    dst_port_max: Mapped[Optional[int]] = mapped_column(Integer)
    offset_pos: Mapped[Optional[int]] = mapped_column(Integer)
    byte_value: Mapped[Optional[str]] = mapped_column(String(8))
    pattern_group: Mapped[Optional[str]] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )


# ─── Compiled Rule Versions ─────────────────────────────────────────────

class CompiledRuleVersion(PGBase):
    __tablename__ = "compiled_rule_versions"
    __table_args__ = {"comment": "编译规则版本管理"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_package_id: Mapped[Optional[int]] = mapped_column(BigInteger)
    signature_count: Mapped[int] = mapped_column(Integer, default=0)
    domain_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    sni_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    url_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    l7_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    ip_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    port_rule_count: Mapped[int] = mapped_column(Integer, default=0)
    compiled_path: Mapped[Optional[str]] = mapped_column(Text)
    checksum: Mapped[Optional[str]] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(
        String(32), default="compiling"
    )  # compiling / active / failed / rollback
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    activated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


# ─── App Misclassification Feedback ─────────────────────────────────────

class MisclassificationFeedback(PGBase):
    __tablename__ = "app_misclassification_feedback"
    __table_args__ = {"comment": "应用误判反馈"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    flow_id: Mapped[Optional[str]] = mapped_column(String(128))
    original_app_id: Mapped[Optional[str]] = mapped_column(String(128))
    original_app_name: Mapped[Optional[str]] = mapped_column(String(256))
    original_category: Mapped[Optional[str]] = mapped_column(String(128))
    original_confidence: Mapped[Optional[int]] = mapped_column(Integer)
    corrected_app_id: Mapped[Optional[str]] = mapped_column(String(128))
    corrected_app_name: Mapped[Optional[str]] = mapped_column(String(256))
    corrected_category: Mapped[Optional[str]] = mapped_column(String(128))
    feedback_user: Mapped[Optional[str]] = mapped_column(String(128))
    feedback_reason: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(
        String(32), default="pending", index=True
    )  # pending / accepted / rejected / converted_to_rule
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Local App Rules ────────────────────────────────────────────────────

class LocalAppRule(PGBase):
    __tablename__ = "local_app_rules"
    __table_args__ = {"comment": "本地校准规则"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    rule_name: Mapped[Optional[str]] = mapped_column(String(256))
    app_id: Mapped[Optional[str]] = mapped_column(String(128), index=True)
    app_name: Mapped[Optional[str]] = mapped_column(String(256))
    category: Mapped[Optional[str]] = mapped_column(String(128))
    matcher_type: Mapped[Optional[str]] = mapped_column(String(64))
    matcher_value: Mapped[Optional[str]] = mapped_column(Text)
    protocol: Mapped[Optional[str]] = mapped_column(String(16))
    dst_port: Mapped[Optional[str]] = mapped_column(String(64))
    confidence_boost: Mapped[int] = mapped_column(Integer, default=30)
    source: Mapped[str] = mapped_column(
        String(64), default="manual"
    )  # manual / ai_suggested / feedback / imported
    status: Mapped[str] = mapped_column(
        String(32), default="draft", index=True
    )  # draft / testing / active / disabled
    hit_count: Mapped[int] = mapped_column(BigInteger, default=0)
    false_positive_count: Mapped[int] = mapped_column(BigInteger, default=0)
    precision_estimate: Mapped[Optional[float]] = mapped_column(Numeric(5, 2))
    created_by: Mapped[Optional[str]] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )


# ─── Setup Feature Config ───────────────────────────────────────────────

class SetupFeatureConfig(PGBase):
    __tablename__ = "setup_feature_config"
    __table_args__ = {"comment": "应用特征库初始化配置"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    feature_source_type: Mapped[str] = mapped_column(String(64), default="upload")
    feature_format: Mapped[str] = mapped_column(String(64), default="oaf_compatible")
    feature_url: Mapped[Optional[str]] = mapped_column(Text)
    auto_update: Mapped[bool] = mapped_column(Boolean, default=False)
    update_interval: Mapped[str] = mapped_column(String(64), default="weekly")
    api_key_credential_id: Mapped[Optional[int]] = mapped_column(BigInteger)
    enable_local_calibration: Mapped[bool] = mapped_column(Boolean, default=True)
    enable_ai_rule_suggestion: Mapped[bool] = mapped_column(Boolean, default=False)
    low_confidence_threshold: Mapped[int] = mapped_column(Integer, default=60)
    block_confidence_threshold: Mapped[int] = mapped_column(Integer, default=85)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), onupdate=text("now()")
    )
