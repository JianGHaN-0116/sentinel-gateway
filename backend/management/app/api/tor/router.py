"""
Sentinel Gateway — Tor Detection API
Tor 流量检测结果查询、统计、检测触发
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser
from app.schemas import (
    TorDetectRequest,
    TorDetectResponse,
    TorStatsResponse,
)

router = APIRouter(tags=["Tor Detection"])


# ─── Tor Stats ──────────────────────────────────────────────────────

@router.get("/stats", response_model=TorStatsResponse)
async def get_tor_stats(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Tor 检测统计数据"""
    from app.core.database import get_ch_engine

    stats = TorStatsResponse()
    ch_engine = get_ch_engine()

    try:
        with ch_engine.connect() as conn:
            # 今日 pcap 文件数 + 会话总数 + Tor 检出
            try:
                r = conn.execute(text("""
                    SELECT
                        uniq(pcap_path) AS pcaps,
                        count() AS sessions,
                        sum(prediction) AS tor_count
                    FROM tor_detection_event
                    WHERE event_time >= today()
                """))
                row = r.fetchone()
                if row:
                    stats.total_pcaps_today = int(row[0]) if row[0] else 0
                    stats.total_sessions_today = int(row[1]) if row[1] else 0
                    stats.tor_detected_today = int(row[2]) if row[2] else 0
                    if stats.total_sessions_today > 0:
                        stats.tor_rate = round(
                            stats.tor_detected_today / stats.total_sessions_today * 100, 2
                        )
            except Exception:
                pass

    except Exception:
        pass

    return stats


# ─── Tor Sessions ───────────────────────────────────────────────────

@router.get("/sessions")
async def get_tor_sessions(
    label: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """查询 Tor 检测会话列表"""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            where = ["1=1"]
            params: dict = {"limit": limit, "offset": offset}

            if label:
                where.append("label = :lbl")
                params["lbl"] = label

            where_clause = " AND ".join(where)
            result = conn.execute(text(f"""
                SELECT event_time, pcap_path, session_index, prediction, label,
                       src_ip, dst_ip, src_port, dst_port, protocol, src_mac, dst_mac
                FROM tor_detection_event
                WHERE {where_clause}
                ORDER BY event_time DESC
                LIMIT :limit OFFSET :offset
            """), params)
            rows = result.fetchall()

            return [
                {
                    "event_time": str(row[0]),
                    "pcap_path": row[1],
                    "session_index": int(row[2]) if row[2] is not None else 0,
                    "prediction": int(row[3]) if row[3] is not None else 0,
                    "label": row[4] or "unknown",
                    "src_ip": row[5] or "",
                    "dst_ip": row[6] or "",
                    "src_port": int(row[7]) if row[7] else 0,
                    "dst_port": int(row[8]) if row[8] else 0,
                    "protocol": row[9] or "",
                    "src_mac": row[10] or "",
                    "dst_mac": row[11] or "",
                }
                for row in rows
            ]
    except Exception:
        return []


# ─── Trigger Detection ──────────────────────────────────────────────

@router.post("/detect", response_model=TorDetectResponse)
async def trigger_tor_detection(
    req: TorDetectRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """手动触发 Tor 检测 — 扫描 pcap 目录并对新文件运行推理"""
    import asyncio
    import os

    from app.core.settings import get_settings
    from app.services.tor.detector import get_detector, run_tor_detection

    settings = get_settings()
    pcap_dir = getattr(settings, "tor_pcap_dir", "/var/lib/sentinel/tor_captures")

    if not os.path.isdir(pcap_dir):
        return TorDetectResponse(error=f"Pcap directory not found: {pcap_dir}")

    # Find newest unprocessed pcap file
    pcap_files = sorted(
        [f for f in os.listdir(pcap_dir) if f.endswith((".pcap", ".pcapng"))],
        key=lambda f: os.path.getmtime(os.path.join(pcap_dir, f)),
        reverse=True,
    )

    if not pcap_files:
        return TorDetectResponse(error="No pcap files found")

    latest = os.path.join(pcap_dir, pcap_files[0])
    result = await asyncio.to_thread(run_tor_detection, latest)

    return TorDetectResponse(
        pcap_path=result["pcap_path"],
        total_sessions=result["total_sessions"],
        tor_sessions=result["tor_sessions"],
        normal_sessions=result["normal_sessions"],
        elapsed_ms=result["elapsed_ms"],
    )
