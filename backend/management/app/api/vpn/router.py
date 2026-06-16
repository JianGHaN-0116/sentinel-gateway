"""
Sentinel Gateway — VPN / Proxy Detection API
VPN 会话查询、远端 IP 画像、检测统计、批量检测触发
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser
from app.schemas import (
    VPNDetectRequest,
    VPNDetectResponse,
    VPNFlowEventResponse,
    VPNRemoteIPProfile,
    VPNStatsResponse,
)

router = APIRouter(tags=["VPN Detection"])


# ─── VPN Stats ──────────────────────────────────────────────────────

@router.get("/stats", response_model=VPNStatsResponse)
async def get_vpn_stats(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """VPN 检测统计数据"""
    from app.core.database import get_ch_engine

    stats = VPNStatsResponse()
    ch_engine = get_ch_engine()

    try:
        with ch_engine.connect() as conn:
            # 今日 flow 总数
            r = conn.execute(text(
                "SELECT count() FROM flow_logs WHERE timestamp >= today()"
            ))
            stats.total_flows_today = r.scalar() or 0

            # VPN 事件 — try vpn_flow_event table
            try:
                r = conn.execute(text(
                    "SELECT count() FROM vpn_flow_event "
                    "WHERE event_time >= today() AND vpn_prediction = 1"
                ))
                stats.vpn_detected_today = r.scalar() or 0
            except Exception:
                stats.vpn_detected_today = 0

            if stats.total_flows_today > 0:
                stats.vpn_rate = round(stats.vpn_detected_today / stats.total_flows_today * 100, 2)

            # Top VPN types
            try:
                r = conn.execute(text(
                    "SELECT vpn_type, count() as cnt FROM vpn_flow_event "
                    "WHERE event_time >= today() AND vpn_prediction = 1 "
                    "GROUP BY vpn_type ORDER BY cnt DESC LIMIT 10"
                ))
                stats.top_vpn_types = [
                    {"type": row[0], "count": int(row[1])} for row in r.fetchall()
                ]
            except Exception:
                stats.top_vpn_types = []

            # Top VPN users
            try:
                r = conn.execute(text(
                    "SELECT user_id, count() as cnt, avg(vpn_probability) as avg_prob "
                    "FROM vpn_flow_event "
                    "WHERE event_time >= today() AND vpn_prediction = 1 AND user_id != '' "
                    "GROUP BY user_id ORDER BY cnt DESC LIMIT 20"
                ))
                stats.top_vpn_users = [
                    {"user_id": row[0], "count": int(row[1]), "avg_probability": round(float(row[2] or 0), 3)}
                    for row in r.fetchall()
                ]
            except Exception:
                stats.top_vpn_users = []

            # Top remote IPs
            try:
                r = conn.execute(text(
                    "SELECT dst_ip, count() as cnt, avg(vpn_probability) as avg_prob "
                    "FROM vpn_flow_event "
                    "WHERE event_time >= today() AND vpn_prediction = 1 "
                    "GROUP BY dst_ip ORDER BY cnt DESC LIMIT 20"
                ))
                stats.top_vpn_remote_ips = [
                    {"remote_ip": row[0], "count": int(row[1]), "avg_probability": round(float(row[2] or 0), 3)}
                    for row in r.fetchall()
                ]
            except Exception:
                stats.top_vpn_remote_ips = []

    except Exception:
        pass

    return stats


# ─── VPN Sessions ──────────────────────────────────────────────────

@router.get("/sessions")
async def get_vpn_sessions(
    user_id: str = Query(default=""),
    confidence_min: float = Query(default=0.5, ge=0.0, le=1.0),
    vpn_type: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """查询 VPN 检测会话列表"""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            where = ["vpn_prediction = 1", f"vpn_probability >= {confidence_min}"]
            params: dict = {"limit": limit, "offset": offset}

            if user_id:
                where.append("user_id = :uid")
                params["uid"] = user_id
            if vpn_type:
                where.append("vpn_type = :vtype")
                params["vtype"] = vpn_type

            where_clause = " AND ".join(where)
            result = conn.execute(text(f"""
                SELECT event_time, trace_id, src_ip, src_port, dst_ip, dst_port,
                       protocol, user_id, device_id, app_id,
                       bytes_up, bytes_down, packets_up, packets_down,
                       duration_ms, vpn_probability, vpn_prediction, vpn_type, threshold
                FROM vpn_flow_event
                WHERE {where_clause}
                ORDER BY event_time DESC
                LIMIT :limit OFFSET :offset
            """), params)
            rows = result.fetchall()

            return [
                {
                    "event_time": str(row[0]),
                    "trace_id": row[1],
                    "src_ip": row[2],
                    "src_port": int(row[3]) if row[3] else 0,
                    "dst_ip": row[4],
                    "dst_port": int(row[5]) if row[5] else 0,
                    "protocol": row[6],
                    "user_id": row[7] or "",
                    "device_id": row[8] or "",
                    "app_id": row[9] or "",
                    "bytes_up": int(row[10]) if row[10] else 0,
                    "bytes_down": int(row[11]) if row[11] else 0,
                    "packets_up": int(row[12]) if row[12] else 0,
                    "packets_down": int(row[13]) if row[13] else 0,
                    "duration_ms": int(row[14]) if row[14] else 0,
                    "vpn_probability": round(float(row[15] or 0), 4),
                    "vpn_prediction": int(row[16]) if row[16] else 0,
                    "vpn_type": row[17] or "unknown",
                    "threshold": round(float(row[18] or 0), 4),
                }
                for row in rows
            ]
    except Exception:
        return []


# ─── VPN Sessions (Aggregated) ─────────────────────────────────────

@router.get("/sessions/aggregated")
async def get_vpn_sessions_aggregated(
    minutes: int = Query(default=5, ge=1, le=60),
    confidence_min: float = Query(default=0.5, ge=0.0, le=1.0),
    limit: int = Query(default=50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """
    聚合 VPN 会话 — 将同一 (user, remote_ip, vpn_type) 的多次检测合并为会话。
    只在 vpn_flow_event 表存在时有效。
    """
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            result = conn.execute(text("""
                SELECT
                    user_id,
                    remote_ip        AS dst_ip,
                    vpn_type,
                    min(event_time)   AS start_time,
                    max(event_time)   AS end_time,
                    count()           AS flow_count,
                    max(vpn_probability) AS max_prob,
                    avg(vpn_probability) AS avg_prob,
                    sum(bytes_up)     AS total_up,
                    sum(bytes_down)   AS total_down,
                    sum(packets_up + packets_down) AS total_pkts,
                    max(duration_ms)  AS max_dur
                FROM vpn_flow_event
                WHERE event_time >= now() - INTERVAL :minutes MINUTE
                  AND vpn_prediction = 1
                  AND vpn_probability >= :conf
                GROUP BY user_id, dst_ip, vpn_type
                ORDER BY flow_count DESC
                LIMIT :limit
            """), {"minutes": minutes, "conf": confidence_min, "limit": limit})
            rows = result.fetchall()

            return [
                {
                    "user_id": row[0] or "",
                    "remote_ip": row[1],
                    "vpn_type": row[2],
                    "start_time": str(row[3]),
                    "end_time": str(row[4]),
                    "flow_count": int(row[5]) if row[5] else 0,
                    "max_probability": round(float(row[6] or 0), 4),
                    "avg_probability": round(float(row[7] or 0), 4),
                    "total_bytes_up": int(row[8]) if row[8] else 0,
                    "total_bytes_down": int(row[9]) if row[9] else 0,
                    "total_packets": int(row[10]) if row[10] else 0,
                    "duration_ms": int(row[11]) if row[11] else 0,
                }
                for row in rows
            ]
    except Exception:
        return []


# ─── Remote IP Profile ─────────────────────────────────────────────

@router.get("/remote-ip/{remote_ip}/profile")
async def get_remote_ip_profile(
    remote_ip: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """远端 IP VPN 画像"""
    from app.core.database import get_ch_engine

    try:
        ch_engine = get_ch_engine()
        with ch_engine.connect() as conn:
            # 基本统计
            r = conn.execute(text("""
                SELECT
                    count() as cnt,
                    uniq(user_id) as users,
                    avg(vpn_probability) as avg_prob,
                    sum(bytes_up) as total_up,
                    sum(bytes_down) as total_down,
                    groupArray(distinct vpn_type) as types
                FROM vpn_flow_event
                WHERE dst_ip = :ip AND vpn_prediction = 1
            """), {"ip": remote_ip})
            row = r.fetchone()

            if not row or row[0] == 0:
                return {"remote_ip": remote_ip, "vpn_flow_count": 0, "unique_users": 0,
                        "vpn_types": [], "avg_probability": 0, "total_bytes_up": 0,
                        "total_bytes_down": 0}

            # Look up ASN/country labels from PostgreSQL
            asn = None
            country = None
            cloud_vendor = None
            risk_score = None
            try:
                from sqlalchemy import select as sa_select
                from app.models import VPNRemoteIPLabel
                lbl_result = await db.execute(
                    sa_select(VPNRemoteIPLabel).where(VPNRemoteIPLabel.remote_ip == remote_ip)
                )
                lbl = lbl_result.scalar_one_or_none()
                if lbl:
                    asn = lbl.asn
                    country = lbl.country
                    cloud_vendor = lbl.cloud_vendor
                    risk_score = lbl.risk_score
            except Exception:
                pass

            # Auto-enrich via ip-api.com fallback (free, no key required)
            if not (asn and country) and not _is_private_ip(remote_ip):
                try:
                    import httpx
                    async with httpx.AsyncClient(timeout=5) as client:
                        resp = await client.get(
                            f"http://ip-api.com/json/{remote_ip}",
                            params={"fields": "as,country,countryCode,isp,org,query"},
                        )
                        if resp.status_code == 200:
                            data = resp.json()
                            asn = asn or data.get("as", "")
                            country = country or data.get("country", "")
                            org = data.get("org", "") or data.get("isp", "")
                            cloud_vendor = cloud_vendor or _detect_cloud(org, asn)
                except Exception:
                    pass

            return {
                "remote_ip": remote_ip,
                "vpn_flow_count": int(row[0]) if row[0] else 0,
                "unique_users": int(row[1]) if row[1] else 0,
                "avg_probability": round(float(row[2] or 0), 4),
                "total_bytes_up": int(row[3]) if row[3] else 0,
                "total_bytes_down": int(row[4]) if row[4] else 0,
                "vpn_types": list(row[5]) if row[5] else [],
                "asn": asn,
                "country": country,
                "cloud_vendor": cloud_vendor,
                "risk_score": risk_score,
                "labels": [],
            }
    except Exception:
        return {}


# ─── Trigger Detection ─────────────────────────────────────────────

@router.post("/detect", response_model=VPNDetectResponse)
async def trigger_vpn_detection(
    req: VPNDetectRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """手动触发 VPN 批量检测"""
    from app.services.vpn import run_vpn_detection_batch
    import asyncio

    result = await asyncio.to_thread(
        run_vpn_detection_batch,
        threshold=req.threshold,
        lookback_minutes=req.lookback_minutes,
    )
    return VPNDetectResponse(**result)


# ─── Explain Prediction ───────────────────────────────────────────

@router.get("/explain/{trace_id}")
async def explain_vpn_prediction(
    trace_id: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """
    解释 VPN 预测：提取该 flow 的 52 维 FlowMiner 特征，对比训练分布生成贡献值。

    FlowMiner 是图级分类器（整个窗口的流构图后一次推理），无法逐特征做 SHAP。
    此处用标准化后的 z-score 近似衡量每个特征偏离正常流量的程度。
    """
    from app.core.database import get_ch_engine
    from app.services.vpn.feature_extractor_flowminer import extract_flowminer_features_nofilter, FLOWMINER_FEATURES

    ch_engine = get_ch_engine()

    # 1. 查 vpn_flow_event
    try:
        with ch_engine.connect() as conn:
            result = conn.execute(text("""
                SELECT trace_id, src_ip, dst_ip, src_port, dst_port,
                       protocol, user_id, device_id, app_id,
                       bytes_up, bytes_down, packets_up, packets_down,
                       duration_ms, vpn_probability, vpn_prediction, vpn_type, threshold
                FROM vpn_flow_event
                WHERE trace_id = :tid
                LIMIT 1
            """), {"tid": trace_id})
            row = result.fetchone()
    except Exception:
        row = None

    if not row:
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=404, content={"detail": "Trace ID not found"})

    vpn_prob = float(row[14] or 0)
    vpn_pred = int(row[15] or 0)
    vpn_type = row[16] or "normal"
    threshold_val = float(row[17] or 0.5)

    flow_dict = {
        "trace_id": row[0], "src_ip": str(row[1] or "0.0.0.0"),
        "dst_ip": str(row[2] or "0.0.0.0"), "src_port": int(row[3] or 0),
        "dst_port": int(row[4] or 0), "protocol": str(row[5] or "tcp"),
        "bytes_up": int(row[9] or 0), "bytes_down": int(row[10] or 0),
        "packets_up": int(row[11] or 0), "packets_down": int(row[12] or 0),
        "duration_ms": int(row[13] or 0),
        "user_id": str(row[6] or ""), "device_id": str(row[7] or ""),
        "app_id": str(row[8] or ""),
    }

    # 2. 提取 52 维特征并计算 z-score 贡献
    feats = extract_flowminer_features_nofilter([flow_dict])
    top_features = _compute_feature_contributions(feats[0] if feats else {})

    # 3. 流量概览
    total_bytes = (flow_dict["bytes_up"] + flow_dict["bytes_down"])
    total_pkts = (flow_dict["packets_up"] + flow_dict["packets_down"])
    dur_s = flow_dict["duration_ms"] / 1000.0 if flow_dict["duration_ms"] > 0 else 0

    return {
        "trace_id": trace_id,
        "vpn_probability": vpn_prob,
        "vpn_prediction": vpn_pred,
        "vpn_type": vpn_type,
        "threshold": threshold_val,
        "model": "FlowMiner GNN",
        "traffic_summary": {
            "protocol": flow_dict["protocol"].upper(),
            "bytes": total_bytes,
            "packets": int(total_pkts),
            "duration_sec": round(dur_s, 1),
            "packets_per_sec": round(total_pkts / max(dur_s, 0.001), 1),
            "down_up_ratio": round(
                flow_dict["bytes_down"] / max(flow_dict["bytes_up"], 1), 2
            ),
        },
        "top_features": top_features,
    }


def _compute_feature_contributions(feat: dict) -> list[dict]:
    """
    将 52 维特征值与训练时的 StandardScaler 分布比较，
    生成类似 SHAP 贡献值的 top_features 列表。
    z > 0 → 偏离正常分布方向 → 标记为推高 VPN 概率

    normalizer.pkl 结构: {mean: [52 floats], scale: [52 floats], feature_cols: [52 strs]}
    mean/scale 与 feature_cols 按索引一一对应。
    """
    import numpy as np
    import pickle, os

    model_dir = os.path.join(
        os.path.dirname(__file__), "..", "..",
        "services", "vpn", "flowminer_model",
    )
    pkl_path = os.path.join(model_dir, "normalizer.pkl")
    try:
        with open(pkl_path, "rb") as f:
            norm = pickle.load(f)
        feat_cols = norm.get("feature_cols", list(_FLOWMINER_FEATURE_DESC.keys()))
        mean_list = norm["mean"]
        scale_list = norm["scale"]
        # 构建 {feature_name: idx} 映射
        col_idx = {c: i for i, c in enumerate(feat_cols)}
    except Exception:
        col_idx = {}
        mean_list = []
        scale_list = []
        feat_cols = list(_FLOWMINER_FEATURE_DESC.keys())  # 用描述 dict 的 key 作为 fallback

    items = []
    for col in feat_cols:
        val = float(feat.get(col, 0) or 0)
        idx = col_idx.get(col)
        if idx is not None and idx < len(mean_list) and idx < len(scale_list):
            m = float(mean_list[idx])
            s = float(scale_list[idx])
        else:
            m = 0.0
            s = 1.0
        if s == 0:
            s = 1
        z = (val - m) / s

        # z-score → contribution: 压缩到 [-1, 1]
        contrib = round(np.clip(z * 0.15, -1.0, 1.0), 6)

        desc = _FLOWMINER_FEATURE_DESC.get(col, col)
        direction = "vpn" if contrib > 0 else "normal"

        items.append({
            "feature": col,
            "contribution": contrib,
            "direction": direction,
            "description": f"{desc}（值={val:.2f}, z={z:+.2f}σ）",
        })

    # 按贡献绝对值降序，取 top 20
    items.sort(key=lambda x: abs(x["contribution"]), reverse=True)
    return items[:20]


_FLOWMINER_FEATURE_DESC: dict[str, str] = {
    "duration": "流持续时间（秒），VPN 隧道通常持续数分钟乃至数小时",
    "total_packets_fwd": "上行包数，VPN 上传通常较稳定",
    "total_packets_bwd": "下行包数",
    "total_bytes_fwd": "上行字节数",
    "total_bytes_bwd": "下行字节数",
    "packets_per_sec": "每秒包速率，VPN 隧道有持续包流",
    "bytes_per_sec": "每秒字节速率",
    "fwd_pkt_len_mean": "上行平均包长，VPN 加密包更接近 MTU",
    "fwd_pkt_len_std": "上行包长标准差，加密使分布更均匀",
    "fwd_pkt_len_min": "上行最小包长",
    "fwd_pkt_len_max": "上行最大包长",
    "bwd_pkt_len_mean": "下行平均包长",
    "bwd_pkt_len_std": "下行包长标准差",
    "bwd_pkt_len_min": "下行最小包长",
    "bwd_pkt_len_max": "下行最大包长",
    "fwd_iat_mean": "上行包间隔平均值，VPN 发送节奏更规律",
    "fwd_iat_std": "上行包间隔标准差",
    "fwd_iat_min": "上行最小包间隔",
    "fwd_iat_max": "上行最大包间隔",
    "bwd_iat_mean": "下行包间隔平均值",
    "bwd_iat_std": "下行包间隔标准差",
    "bwd_iat_min": "下行最小包间隔",
    "bwd_iat_max": "下行最大包间隔",
    "flow_bytes_per_sec": "流速（字节/秒）",
    "flow_packets_per_sec": "流速（包/秒）",
    "fwd_bwd_pkt_ratio": "上下行包数比，VPN 上下行较均衡",
    "fwd_bwd_byte_ratio": "上下行字节比",
    "syn_count": "SYN 计数，正常 TCP 流为 1",
    "fin_count": "FIN 计数",
    "rst_count": "RST 计数，异常连接重置可能为隧道",
    "ack_count": "ACK 计数",
    "psh_count": "PSH 计数",
    "urg_count": "URG 计数",
    "fwd_win_mean": "上行 TCP 窗口均值",
    "fwd_win_std": "上行 TCP 窗口标准差",
    "bwd_win_mean": "下行 TCP 窗口均值",
    "bwd_win_std": "下行 TCP 窗口标准差",
    "fwd_ttl_mean": "上行 TTL 均值",
    "fwd_ttl_std": "上行 TTL 标准差",
    "bwd_ttl_mean": "下行 TTL 均值",
    "bwd_ttl_std": "下行 TTL 标准差",
    "fwd_hdr_len_mean": "上行头部长度均值",
    "bwd_hdr_len_mean": "下行头部长度均值",
    "protocol": "协议，6=TCP 17=UDP，WireGuard/Hysteria 等使用 UDP",
    "src_port": "源端口",
    "dst_port": "目标端口，VPN 常使用特定端口（1194/51820/443 等）",
    "fwd_init_win_bytes": "上行初始窗口字节",
    "bwd_init_win_bytes": "下行初始窗口字节",
    "active_mean": "活跃期平均长度",
    "active_std": "活跃期标准差",
    "idle_mean": "空闲期平均长度",
    "idle_std": "空闲期标准差",
}


# ─── Feature descriptions ────────────────────────────────────────



def _is_private_ip(ip: str) -> bool:
    """判断是否为内网地址"""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private
    except ValueError:
        return True


def _detect_cloud(org: str, asn: str) -> str:
    """从 ISP/ASN 信息推断云厂商"""
    combined = (org + " " + asn).upper()
    if any(k in combined for k in ["AMAZON", "AWS"]):
        return "AWS"
    if "GOOGLE" in combined or "GCP" in combined:
        return "Google Cloud"
    if any(k in combined for k in ["MICROSOFT", "AZURE"]):
        return "Microsoft Azure"
    if "ALIBABA" in combined or "ALIYUN" in combined:
        return "Alibaba Cloud"
    if "TENCENT" in combined:
        return "Tencent Cloud"
    if "HUAWEI" in combined:
        return "Huawei Cloud"
    if "DIGITALOCEAN" in combined:
        return "DigitalOcean"
    if "LINODE" in combined:
        return "Linode"
    if "VULTR" in combined:
        return "Vultr"
    if "ORACLE" in combined:
        return "Oracle Cloud"
    return ""
