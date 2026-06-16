"""
Sentinel Gateway — Events / Logs Query API
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser
from app.schemas import PaginatedResponse

router = APIRouter()


def _query_clickhouse(
    table: str,
    page: int,
    page_size: int,
    conditions: list[str],
    params: dict,
    order_by: str = "timestamp DESC",
) -> PaginatedResponse:
    """Generic ClickHouse query helper."""
    from app.core.database import get_ch_engine

    ch_engine = get_ch_engine()
    where_clause = " AND ".join(conditions) if conditions else "1=1"

    try:
        with ch_engine.connect() as conn:
            count_result = conn.execute(
                text(f"SELECT count() FROM {table} WHERE {where_clause}"),
                params,
            )
            total = count_result.scalar() or 0

            result = conn.execute(
                text(
                    f"SELECT * FROM {table} WHERE {where_clause} "
                    f"ORDER BY {order_by} LIMIT :limit OFFSET :offset"
                ),
                {**params, "limit": page_size, "offset": (page - 1) * page_size},
            )
            rows = result.fetchall()
            columns = result.keys()
            items = [dict(zip(columns, row)) for row in rows]
            for item in items:
                for k, v in item.items():
                    if hasattr(v, "isoformat"):
                        item[k] = v.isoformat()

            return PaginatedResponse(
                items=items,
                total=total,
                page=page,
                page_size=page_size,
                total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
            )
    except Exception:
        return PaginatedResponse(
            items=[], total=0, page=page, page_size=page_size, total_pages=0
        )


# ─── Flow Logs ─────────────────────────────────────────────────────────

@router.get("/flows", response_model=PaginatedResponse)
async def query_flow_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    app_id: str | None = Query(default=None),
    app_category: str | None = Query(default=None),
    action: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query flow logs from ClickHouse."""
    conditions = []
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if src_ip:
        conditions.append("src_ip = :src_ip")
        params["src_ip"] = src_ip
    if dst_ip:
        conditions.append("dst_ip = :dst_ip")
        params["dst_ip"] = dst_ip
    if app_id:
        conditions.append("app_id = :app_id")
        params["app_id"] = app_id
    if app_category:
        conditions.append("app_category = :app_category")
        params["app_category"] = app_category
    if action:
        conditions.append("action = :action")
        params["action"] = action
    if user_id:
        conditions.append("user_id = :user_id")
        params["user_id"] = user_id

    return _query_clickhouse("flow_logs", page, page_size, conditions, params)


# ─── DNS Logs ──────────────────────────────────────────────────────────

@router.get("/dns", response_model=PaginatedResponse)
async def query_dns_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    query_domain: str | None = Query(default=None),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query DNS logs from ClickHouse."""
    conditions = []
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if src_ip:
        conditions.append("src_ip = :src_ip")
        params["src_ip"] = src_ip
    if query_domain:
        conditions.append("query LIKE :query_domain")
        params["query_domain"] = f"%{query_domain}%"

    return _query_clickhouse("dns_logs", page, page_size, conditions, params)


# ─── TLS Logs ──────────────────────────────────────────────────────────

@router.get("/tls", response_model=PaginatedResponse)
async def query_tls_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    sni: str | None = Query(default=None),
    ja3: str | None = Query(default=None),
    app_id: str | None = Query(default=None),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query TLS metadata logs from ClickHouse."""
    conditions = []
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if sni:
        conditions.append("sni LIKE :sni")
        params["sni"] = f"%{sni}%"
    if ja3:
        conditions.append("ja3 = :ja3")
        params["ja3"] = ja3
    if app_id:
        conditions.append("app_id = :app_id")
        params["app_id"] = app_id

    return _query_clickhouse("tls_logs", page, page_size, conditions, params)


# ─── Policy Hit Logs ───────────────────────────────────────────────────

@router.get("/policy-hits", response_model=PaginatedResponse)
async def query_policy_hits(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    policy_id: int | None = Query(default=None),
    action: str | None = Query(default=None),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query policy hit logs from ClickHouse."""
    conditions = []
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if policy_id:
        conditions.append("policy_id = :policy_id")
        params["policy_id"] = policy_id
    if action:
        conditions.append("action = :action")
        params["action"] = action

    return _query_clickhouse("policy_hit_logs", page, page_size, conditions, params)


# ─── Risk Events ───────────────────────────────────────────────────────

@router.get("/risk", response_model=PaginatedResponse)
async def query_risk_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query risk events from ClickHouse (high-risk flows)."""
    conditions = ["risk_score >= 60"]
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if risk_level:
        # Map risk_level to score ranges
        if risk_level == "low":
            conditions.append("risk_score BETWEEN 0 AND 30")
        elif risk_level == "medium":
            conditions.append("risk_score BETWEEN 31 AND 60")
        elif risk_level == "high":
            conditions.append("risk_score BETWEEN 61 AND 80")
        elif risk_level == "critical":
            conditions.append("risk_score BETWEEN 81 AND 100")
    if user_id:
        conditions.append("user_id = :user_id")
        params["user_id"] = user_id

    return _query_clickhouse("flow_logs", page, page_size, conditions, params)
