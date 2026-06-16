"""
Sentinel Gateway — 审计报告 API
数据驱动的日报/周报/月报，从 ClickHouse 实时生成。
"""
from __future__ import annotations

from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db, get_ch_engine
from app.models import AdminUser

router = APIRouter()


def _time_range(report_type: str) -> tuple[datetime, datetime, str]:
    """计算报告时间范围"""
    now = datetime.utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if report_type == "daily":
        return today, now, "日报"
    elif report_type == "weekly":
        start = today - timedelta(days=today.weekday())
        return start, now, "周报"
    elif report_type == "monthly":
        start = today.replace(day=1)
        return start, now, "月报"
    else:
        raise HTTPException(400, f"Unknown report type: {report_type}")


def _build_report(report_type: str, start: datetime, end: datetime, label: str) -> dict:
    """从 ClickHouse 构建结构化报告"""
    ch = get_ch_engine()
    report: dict = {
        "report_type": report_type,
        "label": label,
        "generated_at": datetime.utcnow().isoformat(),
        "period": {"start": start.isoformat(), "end": end.isoformat()},
    }

    with ch.connect() as conn:
        # ── 总流量 ──
        r = conn.execute(text(
            "SELECT count(), sum(bytes_up + bytes_down) "
            "FROM flow_logs WHERE timestamp >= :start AND timestamp <= :end"
        ), {"start": start, "end": end})
        row = r.fetchone()
        report["total_flows"] = int(row[0] or 0)
        report["total_bytes"] = int(row[1] or 0)

        # ── 活跃用户/设备 ──
        r = conn.execute(text(
            "SELECT uniq(user_id), uniq(device_id) "
            "FROM flow_logs WHERE timestamp >= :start AND timestamp <= :end"
        ), {"start": start, "end": end})
        row = r.fetchone()
        report["active_users"] = int(row[0] or 0)
        report["active_devices"] = int(row[1] or 0)

        # ── VPN 检测 ──
        try:
            r = conn.execute(text(
                "SELECT count() FROM vpn_flow_event "
                "WHERE event_time >= :start AND event_time <= :end AND vpn_prediction = 1"
            ), {"start": start, "end": end})
            report["vpn_detected"] = int(r.scalar() or 0)
            r = conn.execute(text(
                "SELECT vpn_type, count() c FROM vpn_flow_event "
                "WHERE event_time >= :start AND event_time <= :end AND vpn_prediction = 1 "
                "GROUP BY vpn_type ORDER BY c DESC LIMIT 10"
            ), {"start": start, "end": end})
            report["top_vpn_types"] = [{"type": row[0], "count": int(row[1])} for row in r.fetchall()]
        except Exception:
            report["vpn_detected"] = 0
            report["top_vpn_types"] = []

        # ── 高风险事件 ──
        r = conn.execute(text(
            "SELECT count() FROM flow_logs "
            "WHERE risk_score >= 60 AND timestamp >= :start AND timestamp <= :end"
        ), {"start": start, "end": end})
        report["high_risk_events"] = int(r.scalar() or 0)

        # ── 策略拦截 ──
        r = conn.execute(text(
            "SELECT count() FROM flow_logs "
            "WHERE action = 'block' AND timestamp >= :start AND timestamp <= :end"
        ), {"start": start, "end": end})
        report["blocks"] = int(r.scalar() or 0)

        # ── DLP 命中 ──
        try:
            r = conn.execute(text(
                "SELECT count() FROM dlp_events "
                "WHERE timestamp >= :start AND timestamp <= :end"
            ), {"start": start, "end": end})
            report["dlp_hits"] = int(r.scalar() or 0)
        except Exception:
            report["dlp_hits"] = 0

        # ── 应用排行 top 10 ──
        try:
            r = conn.execute(text(
                "SELECT app_id, count() c, sum(bytes_up + bytes_down) b "
                "FROM flow_logs "
                "WHERE timestamp >= :start AND timestamp <= :end AND app_id != '' "
                "GROUP BY app_id ORDER BY c DESC LIMIT 10"
            ), {"start": start, "end": end})
            report["top_apps"] = [
                {"app": row[0], "flows": int(row[1]), "bytes": int(row[2] or 0)}
                for row in r.fetchall()
            ]
        except Exception:
            report["top_apps"] = []

        # ── 高风险用户 top 10 ──
        try:
            r = conn.execute(text(
                "SELECT user_id, count() c, avg(risk_score) r "
                "FROM flow_logs "
                "WHERE timestamp >= :start AND timestamp <= :end AND risk_score > 0 AND user_id != '' "
                "GROUP BY user_id ORDER BY c DESC LIMIT 10"
            ), {"start": start, "end": end})
            report["top_risk_users"] = [
                {"user": row[0], "events": int(row[1]), "avg_risk": round(float(row[2] or 0), 1)}
                for row in r.fetchall()
            ]
        except Exception:
            report["top_risk_users"] = []

        # ── 带宽趋势（按小时聚合） ──
        try:
            r = conn.execute(text(
                "SELECT toStartOfHour(timestamp) h, sum(bytes_up + bytes_down) * 8 / 3600.0 / 1e6 mbps "
                "FROM flow_logs "
                "WHERE timestamp >= :start AND timestamp <= :end "
                "GROUP BY h ORDER BY h"
            ), {"start": start, "end": end})
            report["bandwidth_trend"] = [
                {"time": str(row[0]), "mbps": round(float(row[1] or 0), 2)}
                for row in r.fetchall()
            ]
        except Exception:
            report["bandwidth_trend"] = []

        # ── 摘要 ──
        avg_risk_pct = round(
            (report["vpn_detected"] / report["total_flows"] * 100)
            if report["total_flows"] > 0 else 0, 2
        )
        report["summary"] = (
            f"{label}统计：共 {report['total_flows']:,} 条流量、{report['active_users']} 个活跃用户、"
            f"{report['active_devices']} 台设备。检测到 {report['vpn_detected']} 条 VPN 流量 "
            f"({avg_risk_pct}%)、{report['high_risk_events']} 个高风险事件、"
            f"{report['dlp_hits']} 次 DLP 命中、{report['blocks']} 次策略拦截。"
        )

    return report


# ─── Endpoints ────────────────────────────────────────────────────

@router.get("/daily")
async def get_daily_report(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """生成今日日报"""
    start, end, label = _time_range("daily")
    return _build_report("daily", start, end, label)


@router.get("/weekly")
async def get_weekly_report(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """生成本周周报"""
    start, end, label = _time_range("weekly")
    return _build_report("weekly", start, end, label)


@router.get("/monthly")
async def get_monthly_report(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """生成本月月报"""
    start, end, label = _time_range("monthly")
    return _build_report("monthly", start, end, label)


@router.get("/export/{report_type}")
async def export_report(
    report_type: str,
    format: str = Query("json", pattern="^(json|csv)$"),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """导出报告 (JSON/CSV)"""
    start, end, label = _time_range(report_type)
    data = _build_report(report_type, start, end, label)

    if format == "csv":
        import io, csv as csv_mod
        buf = io.StringIO()
        writer = csv_mod.writer(buf)
        writer.writerow(["metric", "value"])
        for k, v in data.items():
            if k not in ("period", "top_vpn_types", "top_apps", "top_risk_users", "bandwidth_trend"):
                writer.writerow([k, v])
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")

    return data
