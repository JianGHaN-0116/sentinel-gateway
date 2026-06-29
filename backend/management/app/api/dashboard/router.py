"""
Sentinel Gateway — Dashboard API
Real-time metrics, rankings, and monitoring data.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser
from app.schemas import (
    AppRanking,
    DashboardMetrics,
    UserRiskRanking,
)

router = APIRouter()


@router.get("/metrics", response_model=DashboardMetrics)
async def get_dashboard_metrics(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get real-time dashboard metrics."""
    from app.core.database import get_ch_engine

    metrics = DashboardMetrics(
        current_throughput_mbps=0.0,
        active_users=0,
        active_devices=0,
        blocks_today=0,
        dlp_hits_today=0,
        high_risk_events_today=0,
        total_flows_today=0,
    )

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            # Blocks today
            result = conn.execute(text(
                "SELECT count() FROM flow_logs WHERE action = 'block' AND timestamp >= today()"
            ))
            metrics.blocks_today = result.scalar() or 0

            # DLP hits today
            result = conn.execute(text(
                "SELECT count() FROM dlp_events WHERE timestamp >= today()"
            ))
            metrics.dlp_hits_today = result.scalar() or 0

            # High risk events today
            result = conn.execute(text(
                "SELECT count() FROM flow_logs WHERE risk_score >= 60 AND timestamp >= today()"
            ))
            metrics.high_risk_events_today = result.scalar() or 0

            # Total flows today
            result = conn.execute(text(
                "SELECT count() FROM flow_logs WHERE timestamp >= today()"
            ))
            metrics.total_flows_today = result.scalar() or 0

            # Active users (today — instant-on)
            result = conn.execute(text(
                "SELECT uniq(user_id) FROM flow_logs WHERE timestamp >= today()"
            ))
            metrics.active_users = result.scalar() or 0

            # Active devices (today — instant-on)
            result = conn.execute(text(
                "SELECT uniq(device_id) FROM flow_logs WHERE timestamp >= today()"
            ))
            metrics.active_devices = result.scalar() or 0

            # Current throughput — read from system_metrics (same data source as nload:
            # /sys/class/net/<iface>/statistics/rx_bytes and tx_bytes, collected every 1s).
            result = conn.execute(text(
                "SELECT throughput_mbps FROM system_metrics "
                "WHERE timestamp >= now() - INTERVAL 5 SECOND "
                "ORDER BY timestamp DESC LIMIT 1"
            ))
            throughput = result.scalar()
            metrics.current_throughput_mbps = float(throughput) if throughput else 0.0

    except Exception:
        pass  # ClickHouse might not be available

    return metrics


@router.get("/app-ranking")
async def get_app_ranking(
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get top applications by traffic volume (only apps known to the signature library)."""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text(
                "SELECT app_id, "
                "count() as flow_count, "
                "sum(bytes_up + bytes_down) as total_bytes, "
                "avg(app_confidence) as avg_confidence "
                "FROM flow_logs "
                "WHERE timestamp >= today() AND app_id != '' "
                "GROUP BY app_id "
                "ORDER BY total_bytes DESC "
                "LIMIT :limit"
            ), {"limit": limit * 3})  # fetch more to allow filtering
            rows = result.fetchall()

        if not rows:
            return []

        # Collect app_ids for lookup
        app_ids = [row[0] for row in rows]

        # Look up app_name + category from all signature sources
        app_meta: dict[str, dict[str, str]] = {}  # app_id -> {name, category}

        try:
            from sqlalchemy import select as sa_select
            from app.models import AppSignature, AppSignatureNormalized, CustomApp

            # 1) app_signatures (highest priority)
            sig_result = await db.execute(
                sa_select(AppSignature.app_id, AppSignature.app_name, AppSignature.category)
                .where(AppSignature.app_id.in_(app_ids))
            )
            for r in sig_result:
                app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}

            # 2) app_signatures_normalized (fill gaps)
            still_missing = [aid for aid in app_ids if aid not in app_meta]
            if still_missing:
                norm_result = await db.execute(
                    sa_select(AppSignatureNormalized.app_id, AppSignatureNormalized.app_name, AppSignatureNormalized.app_category)
                    .where(AppSignatureNormalized.app_id.in_(still_missing))
                )
                for r in norm_result:
                    if r[0] not in app_meta:
                        app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}

            # 3) custom_apps (fill remaining gaps)
            still_missing2 = [aid for aid in app_ids if aid not in app_meta]
            if still_missing2:
                cust_result = await db.execute(
                    sa_select(CustomApp.app_id, CustomApp.app_name, CustomApp.category)
                    .where(CustomApp.app_id.in_(still_missing2))
                )
                for r in cust_result:
                    if r[0] not in app_meta:
                        app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}
        except Exception:
            pass

        # Build result: only include apps found in signature library
        result_list = []
        for row in rows:
            aid = row[0]
            if aid not in app_meta:
                continue  # skip unknown apps
            meta = app_meta[aid]
            result_list.append({
                "app_id": aid,
                "app_name": meta["name"],
                "category": meta["category"] or "通用",
                "flow_count": int(row[1]) if row[1] else 0,
                "total_bytes": int(row[2]) if row[2] else 0,
                "confidence": int(float(row[3])) if row[3] else 0,
            })
            if len(result_list) >= limit:
                break

        return result_list
    except Exception:
        return []


@router.get("/user-risk-ranking")
async def get_user_risk_ranking(
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get top users by risk score."""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text(
                "SELECT user_id, max(risk_score) as risk_score, "
                "countIf(action = 'block' OR action = 'alert') as alerts_count "
                "FROM flow_logs "
                "WHERE timestamp >= today() AND user_id != '' "
                "GROUP BY user_id "
                "ORDER BY risk_score DESC "
                "LIMIT :limit"
            ), {"limit": limit})
            rows = result.fetchall()
            return [
                {
                    "user_id": row[0],
                    "username": row[0],
                    "risk_score": int(row[1]) if row[1] else 0,
                    "risk_level": (
                        "critical" if row[1] and row[1] >= 81 else
                        "high" if row[1] and row[1] >= 61 else
                        "medium" if row[1] and row[1] >= 31 else
                        "low"
                    ),
                    "alerts_count": int(row[2]) if row[2] else 0,
                }
                for row in rows
            ]
    except Exception:
        return []


@router.get("/traffic-trend")
async def get_traffic_trend(
    window: str = Query(default="24h", description="Time window: 5m, 1h, 6h, 12h, 24h"),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get traffic trend data for charts with adaptive time buckets."""
    from app.core.database import get_ch_engine

    # Map window → (duration_sec, bucket SQL expression, bucket label)
    window_map: dict[str, tuple[int, str, str]] = {
        "5m":  (300,   "toStartOfInterval(timestamp, INTERVAL 10 SECOND)", "10s"),
        "1h":  (3600,  "toStartOfMinute(timestamp)",                        "1m"),
        "6h":  (21600, "toStartOfInterval(timestamp, INTERVAL 5 MINUTE)",  "5m"),
        "12h": (43200, "toStartOfInterval(timestamp, INTERVAL 15 MINUTE)", "15m"),
        "24h": (86400, "toStartOfHour(timestamp)",                          "1h"),
    }
    duration, bucket, _bucket_label = window_map.get(window, window_map["24h"])

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text(f"""
                SELECT
                    {bucket} AS bucket_time,
                    sum(network_rx_bytes + network_tx_bytes) AS total_bytes,
                    max(active_flows) AS flows
                FROM system_metrics
                WHERE timestamp >= now() - INTERVAL :duration SECOND
                GROUP BY bucket_time
                ORDER BY bucket_time
            """), {"duration": duration})
            rows = result.fetchall()
            return [
                {
                    "timestamp": row[0].isoformat() if hasattr(row[0], "isoformat") else str(row[0]),
                    "total_bytes": int(row[1]) if row[1] else 0,
                    "flows": int(row[2]) if row[2] else 0,
                }
                for row in rows
            ]
    except Exception:
        return []


@router.get("/policy-hit-trend")
async def get_policy_hit_trend(
    hours: int = Query(default=24, ge=1, le=168),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get policy hit trend data."""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text(
                "SELECT toStartOfHour(timestamp) as hour, "
                "action, count() as hits "
                "FROM policy_hit_logs "
                "WHERE timestamp >= now() - INTERVAL :hours HOUR "
                "GROUP BY hour, action "
                "ORDER BY hour"
            ), {"hours": hours})
            rows = result.fetchall()
            return [
                {
                    "timestamp": row[0].isoformat() if hasattr(row[0], "isoformat") else str(row[0]),
                    "action": row[1],
                    "hits": int(row[2]) if row[2] else 0,
                }
                for row in rows
            ]
    except Exception:
        return []


@router.get("/device-app-mapping")
async def get_device_app_mapping(
    minutes: int = Query(default=5, ge=1, le=60),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get device → triggered applications mapping (last N minutes, only known apps)."""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text("""
                SELECT
                    device_id,
                    app_id,
                    any(src_ip) AS device_ip,
                    count() AS flow_count,
                    sum(bytes_up + bytes_down) AS total_bytes,
                    avg(app_confidence) AS avg_confidence
                FROM flow_logs
                WHERE timestamp >= now() - INTERVAL :minutes MINUTE
                  AND device_id != ''
                  AND app_id != ''
                  AND app_id != 'unknown'
                GROUP BY device_id, app_id
                ORDER BY total_bytes DESC
                LIMIT 200
            """), {"minutes": minutes})
            rows = result.fetchall()

        if not rows:
            return []

        # Collect app_ids for lookup
        app_ids = list({row[1] for row in rows})

        # Look up app_name + category from all signature sources
        app_meta: dict[str, dict[str, str]] = {}

        try:
            from sqlalchemy import select as sa_select
            from app.models import AppSignature, AppSignatureNormalized, CustomApp

            # 1) app_signatures
            sig_result = await db.execute(
                sa_select(AppSignature.app_id, AppSignature.app_name, AppSignature.category)
                .where(AppSignature.app_id.in_(app_ids))
            )
            for r in sig_result:
                app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}

            # 2) app_signatures_normalized
            still_missing = [aid for aid in app_ids if aid not in app_meta]
            if still_missing:
                norm_result = await db.execute(
                    sa_select(AppSignatureNormalized.app_id, AppSignatureNormalized.app_name, AppSignatureNormalized.app_category)
                    .where(AppSignatureNormalized.app_id.in_(still_missing))
                )
                for r in norm_result:
                    if r[0] not in app_meta:
                        app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}

            # 3) custom_apps
            still_missing2 = [aid for aid in app_ids if aid not in app_meta]
            if still_missing2:
                cust_result = await db.execute(
                    sa_select(CustomApp.app_id, CustomApp.app_name, CustomApp.category)
                    .where(CustomApp.app_id.in_(still_missing2))
                )
                for r in cust_result:
                    if r[0] not in app_meta:
                        app_meta[r[0]] = {"name": r[1] or r[0], "category": r[2] or ""}
        except Exception:
            pass

        # Build result
        result_list = []
        for row in rows:
            aid = row[1]
            meta = app_meta.get(aid, {"name": aid, "category": "通用"})
            result_list.append({
                "device_id": row[0],
                "device_ip": row[2] or row[0],
                "app_id": aid,
                "app_name": meta["name"],
                "category": meta["category"] or "通用",
                "flow_count": int(row[3]) if row[3] else 0,
                "total_bytes": int(row[4]) if row[4] else 0,
                "confidence": int(float(row[5])) if row[5] else 0,
            })

        return result_list
    except Exception:
        return []
