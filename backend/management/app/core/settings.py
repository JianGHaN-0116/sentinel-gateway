"""
Sentinel Gateway — Settings Management
Loads configuration from TOML file, environment variables, and CLI args.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Optional

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PostgreSQLSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_PG_")
    host: str = Field(default="localhost")
    port: int = Field(default=5432)
    user: str = Field(default="sentinel")
    password: SecretStr = Field(default=SecretStr(""))
    database: str = Field(default="sentinel_gateway")
    pool_size: int = Field(default=20, ge=5, le=100)
    max_overflow: int = Field(default=10, ge=0, le=50)
    pool_recycle: int = Field(default=1800)    # 30 min — recycle before PG kills
    pool_timeout: int = Field(default=30, ge=5, le=120)  # Wait up to 30s for a connection
    echo: bool = Field(default=False)

    @property
    def dsn(self) -> str:
        return (
            f"postgresql+asyncpg://{self.user}:{self.password.get_secret_value()}"
            f"@{self.host}:{self.port}/{self.database}"
        )

    @property
    def dsn_sync(self) -> str:
        return (
            f"postgresql://{self.user}:{self.password.get_secret_value()}"
            f"@{self.host}:{self.port}/{self.database}"
        )


class ClickHouseSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_CH_")
    host: str = Field(default="localhost")
    port: int = Field(default=9000)
    http_port: int = Field(default=8123)
    user: str = Field(default="sentinel")
    password: SecretStr = Field(default=SecretStr(""))
    database: str = Field(default="sentinel_events")
    pool_min: int = Field(default=5)
    pool_max: int = Field(default=20)


class RedisSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_REDIS_")
    url: str = Field(default="redis://localhost:6379/0")
    max_connections: int = Field(default=50, ge=10, le=500)


class SecuritySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_SECURITY_")
    secret_key: str = Field(
        default_factory=lambda: secrets.token_urlsafe(64),
    )
    bcrypt_rounds: int = Field(default=12, ge=4, le=14)
    encryption_key: str = Field(
        default_factory=lambda: secrets.token_hex(32),
    )
    access_token_expire_minutes: int = Field(default=30)
    refresh_token_expire_days: int = Field(default=7)
    allowed_hosts: list[str] = Field(default_factory=lambda: ["*"])
    cors_origins: list[str] = Field(default_factory=lambda: ["*"])


class DataPlaneSettings(BaseSettings):
    grpc_address: str = Field(default="unix:///var/run/sentinel/dataplane.sock")
    http_address: str = Field(default="http://127.0.0.1:9001")


class LoggingSettings(BaseSettings):
    level: str = Field(default="INFO")
    format: str = Field(default="json")
    output: str = Field(default="stdout")


class FeaturesSettings(BaseSettings):
    ai_enabled: bool = Field(default=False)
    dlp_enabled: bool = Field(default=True)
    zero_trust_enabled: bool = Field(default=True)
    app_classification_enabled: bool = Field(default=True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_nested_delimiter="__",
        case_sensitive=False,
    )
    app_name: str = Field(default="sentinel-gateway")
    app_version: str = Field(default="1.0.0")
    debug: bool = Field(default=False)
    server_host: str = Field(default="0.0.0.0")
    server_port: int = Field(default=8000)
    server_workers: int = Field(default=4)

    postgresql: PostgreSQLSettings = Field(default_factory=PostgreSQLSettings)
    clickhouse: ClickHouseSettings = Field(default_factory=ClickHouseSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    dataplane: DataPlaneSettings = Field(default_factory=DataPlaneSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    features: FeaturesSettings = Field(default_factory=FeaturesSettings)


_settings: Optional[Settings] = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reload_settings() -> Settings:
    global _settings
    _settings = Settings()
    return _settings
