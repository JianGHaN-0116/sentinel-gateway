"""
Sentinel Gateway — Database Engines & Session Management
"""
from __future__ import annotations

from typing import AsyncGenerator

from clickhouse_sqlalchemy import engines, types
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, declarative_base

from app.core.settings import Settings, get_settings

# ─── PostgreSQL async engine ────────────────────────────────────────────

_pg_async_engine = None
_pg_async_sessionmaker = None


def _build_pg_async_url(settings: Settings) -> str:
    pg = settings.postgresql
    return (
        f"postgresql+asyncpg://{pg.user}:{pg.password.get_secret_value()}"
        f"@{pg.host}:{pg.port}/{pg.database}"
    )


async def get_pg_async_engine():
    global _pg_async_engine
    if _pg_async_engine is None:
        settings = get_settings()
        _pg_async_engine = create_async_engine(
            _build_pg_async_url(settings),
            pool_size=settings.postgresql.pool_size,
            max_overflow=settings.postgresql.max_overflow,
            pool_recycle=settings.postgresql.pool_recycle,
            pool_timeout=settings.postgresql.pool_timeout,
            pool_pre_ping=True,
            echo=settings.postgresql.echo,
        )
    return _pg_async_engine


async def get_pg_async_session() -> AsyncGenerator[AsyncSession, None]:
    global _pg_async_sessionmaker
    if _pg_async_sessionmaker is None:
        engine = await get_pg_async_engine()
        _pg_async_sessionmaker = async_sessionmaker(
            engine, class_=AsyncSession, expire_on_commit=False
        )
    session = _pg_async_sessionmaker()
    try:
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


# ─── PostgreSQL sync engine (for Alembic) ──────────────────────────────

def get_pg_sync_engine():
    settings = get_settings()
    pg = settings.postgresql
    url = (
        f"postgresql://{pg.user}:{pg.password.get_secret_value()}"
        f"@{pg.host}:{pg.port}/{pg.database}"
    )
    return create_engine(url, echo=pg.echo, pool_pre_ping=True)


# ─── ClickHouse engine ─────────────────────────────────────────────────

_ch_engine = None


def get_ch_engine():
    global _ch_engine
    if _ch_engine is None:
        settings = get_settings()
        ch = settings.clickhouse
        url = (
            f"clickhouse+http://{ch.user}:{ch.password.get_secret_value()}"
            f"@{ch.host}:{ch.http_port}/{ch.database}"
        )
        _ch_engine = create_engine(
            url,
            pool_size=ch.pool_min,
            max_overflow=ch.pool_max - ch.pool_min,
            pool_recycle=3600,
        )
    return _ch_engine


# ─── Declarative bases ─────────────────────────────────────────────────

class PGBase(DeclarativeBase):
    """Base for all PostgreSQL models."""
    pass


CHBase = declarative_base()
"""Base for all ClickHouse models."""


# ─── Dependency injection shortcut ─────────────────────────────────────

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    gen = get_pg_async_session()
    try:
        async for session in gen:
            yield session
    finally:
        await gen.aclose()
