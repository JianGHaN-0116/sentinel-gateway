"""
VPN 批量检测服务 — FlowMiner GNN 版本

与旧版 LightGBM per-flow 检测器的关键区别：
- FlowMiner 是图级分类器：将窗口内全部 flow 构建为交互图，输出单一 VPN 概率
- 按 user_id 分组：每个用户的 flow 独立构图推理
- 同组内所有 flow 共享相同的 VPN 概率和类型

流程：
1. 从 ClickHouse flow_logs 拉取最近 N 分钟的 flow
2. 提取 FlowMiner 52 维特征
3. 按 user_id 分组，每组构建图并推理
4. 为每组内的每条 flow 写入 vpn_flow_event
"""
from __future__ import annotations

import time
import random
from typing import List, Optional

import numpy as np
from sqlalchemy import text

from app.core.database import get_ch_engine
from app.core.settings import get_settings
from app.services.vpn.detector import get_detector
from app.services.vpn.feature_extractor_flowminer import extract_flowminer_features

# 批量大小（从 ClickHouse 一次拉取的最大 flow 数）
BATCH_SIZE = 10000
# 每用户每次推理的最大 flow 数（超出则随机采样，防止大图导致虚高 VPN 概率）
MAX_FLOWS_PER_USER = 200
# VPN 概率阈值（默认 0.5；告警场景建议 0.70）
DEFAULT_THRESHOLD = 0.5
# 定时检测间隔 (秒)
DETECTION_INTERVAL = 30


def run_vpn_detection_batch(
    threshold: float = DEFAULT_THRESHOLD,
    lookback_minutes: int = 5,
) -> dict:
    """
    从 ClickHouse 拉取最近 N 分钟的 flow，按用户分组运行 FlowMiner 图级检测。

    Returns:
        {"total": N, "vpn_count": N, "nonvpn_count": N, "errors": N,
         "users_scanned": N, "users_vpn": N}
    """
    ch_engine = get_ch_engine()
    detector = get_detector()

    total = 0
    vpn_count = 0
    nonvpn_count = 0
    errors = 0
    users_scanned = 0
    users_vpn = 0

    try:
        with ch_engine.connect() as conn:
            result = conn.execute(text(f"""
                SELECT
                    trace_id,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    bytes_up,
                    bytes_down,
                    packets_up,
                    packets_down,
                    duration_ms,
                    user_id,
                    device_id,
                    app_id,
                    app_category,
                    app_confidence,
                    risk_score,
                    timestamp
                FROM flow_logs
                WHERE timestamp >= now() - INTERVAL :minutes MINUTE
                  AND duration_ms > 0
                  AND (bytes_up + bytes_down) > 0
                  AND dst_ip != '255.255.255.255'
                ORDER BY timestamp DESC
                LIMIT :limit
            """), {"minutes": lookback_minutes, "limit": BATCH_SIZE})
            rows = result.fetchall()

        if not rows:
            return {"total": 0, "vpn_count": 0, "nonvpn_count": 0, "errors": 0,
                    "users_scanned": 0, "users_vpn": 0}

        total = len(rows)

        # 转换为 dict list
        flow_dicts = []
        for row in rows:
            flow_dicts.append({
                "trace_id": row[0],
                "src_ip": str(row[1] or "0.0.0.0"),
                "dst_ip": str(row[2] or "0.0.0.0"),
                "src_port": int(row[3] or 0),
                "dst_port": int(row[4] or 0),
                "protocol": str(row[5] or "tcp"),
                "bytes_up": int(row[6] or 0),
                "bytes_down": int(row[7] or 0),
                "packets_up": int(row[8] or 0),
                "packets_down": int(row[9] or 0),
                "duration_ms": int(row[10] or 0),
                "user_id": str(row[11] or ""),
                "device_id": str(row[12] or ""),
                "app_id": str(row[13] or ""),
                "app_category": str(row[14] or ""),
                "app_confidence": float(row[15] or 0),
                "risk_score": float(row[16] or 0),
                "timestamp": row[17],
            })

        # ─── 提取 FlowMiner 52 维特征 ─────────────────────────────
        enriched_flows = extract_flowminer_features(flow_dicts)

        # ─── 按 user_id 分组，每组独立构图推理 ─────────────────────
        from collections import defaultdict
        user_groups: dict[str, list] = defaultdict(list)
        for i, ef in enumerate(enriched_flows):
            uid = ef.get("user_id", "") or "__unknown__"
            user_groups[uid].append((i, ef))

        # ─── 每用户推理 + 汇总结果 ──────────────────────────────
        # 结果：(flow_index, vpn_prob, vpn_pred, vpn_type)
        detection_results: dict[int, tuple] = {}

        for uid, group in user_groups.items():
            users_scanned += 1
            group_flows = [item[1] for item in group]
            group_indices = [item[0] for item in group]

            # 流量过多时随机采样，避免大图导致虚高 VPN 概率
            if len(group_flows) > MAX_FLOWS_PER_USER:
                sampled = random.sample(
                    list(zip(group_indices, group_flows)), MAX_FLOWS_PER_USER
                )
                group_indices = [s[0] for s in sampled]
                group_flows = [s[1] for s in sampled]

            if len(group_flows) < 5:
                # < 5 flows 不足以构图，跳过
                for idx in group_indices:
                    detection_results[idx] = (0.0, 0, "insufficient_data")
                continue

            try:
                report = detector.predict_window(
                    group_flows,
                    source=f"user-{uid}-{lookback_minutes}min",
                )
                vpn_prob = report["vpn_probability"]
                vpn_pred = 1 if vpn_prob >= threshold else 0
                vpn_type = _classify_vpn_type_from_group(group_flows, vpn_prob)

                if vpn_pred == 1:
                    users_vpn += 1
                    vpn_count += len(group_indices)
                else:
                    nonvpn_count += len(group_indices)

                # 同组所有 flow 标记相同概率
                for idx in group_indices:
                    detection_results[idx] = (vpn_prob, vpn_pred, vpn_type)

            except Exception:
                errors += 1
                for idx in group_indices:
                    detection_results[idx] = (0.0, 0, "error")

        # ─── 批量写入 ClickHouse vpn_flow_event ──────────────────
        vpn_events = []
        for i, flow in enumerate(flow_dicts):
            if i not in detection_results:
                continue
            vpn_prob, vpn_pred, vpn_type = detection_results[i]

            vpn_events.append({
                "event_time": flow["timestamp"],
                "trace_id": flow["trace_id"],
                "src_ip": flow["src_ip"],
                "src_port": int(flow["src_port"] or 0),
                "dst_ip": flow["dst_ip"],
                "dst_port": int(flow["dst_port"] or 0),
                "protocol": flow["protocol"],
                "user_id": flow["user_id"],
                "device_id": flow["device_id"],
                "app_id": flow["app_id"],
                "bytes_up": int(flow["bytes_up"] or 0),
                "bytes_down": int(flow["bytes_down"] or 0),
                "packets_up": int(flow["packets_up"] or 0),
                "packets_down": int(flow["packets_down"] or 0),
                "duration_ms": int(flow["duration_ms"] or 0),
                "vpn_probability": vpn_prob,
                "vpn_prediction": vpn_pred,
                "vpn_type": vpn_type if vpn_pred == 1 else "normal",
                "threshold": threshold,
            })

        if vpn_events:
            try:
                from clickhouse_driver import Client as CHClient

                ch_settings = get_settings().clickhouse
                ch_client = CHClient(
                    host=ch_settings.host,
                    port=ch_settings.port,
                    user=ch_settings.user,
                    password=ch_settings.password.get_secret_value(),
                    database=ch_settings.database,
                )
                ch_client.execute(
                    "INSERT INTO vpn_flow_event "
                    "(event_time, trace_id, src_ip, src_port, dst_ip, dst_port,"
                    " protocol, user_id, device_id, app_id,"
                    " bytes_up, bytes_down, packets_up, packets_down,"
                    " duration_ms, vpn_probability, vpn_prediction, vpn_type, threshold) "
                    "VALUES",
                    [(
                        ev["event_time"], ev["trace_id"],
                        ev["src_ip"], ev["src_port"],
                        ev["dst_ip"], ev["dst_port"],
                        ev["protocol"], ev["user_id"], ev["device_id"],
                        ev["app_id"], ev["bytes_up"], ev["bytes_down"],
                        ev["packets_up"], ev["packets_down"],
                        ev["duration_ms"], ev["vpn_probability"],
                        ev["vpn_prediction"], ev["vpn_type"],
                        ev["threshold"],
                    ) for ev in vpn_events],
                )
            except Exception:
                errors += len(vpn_events)

    except Exception:
        errors = 1

    return {
        "total": total,
        "vpn_count": vpn_count,
        "nonvpn_count": nonvpn_count,
        "errors": errors,
        "users_scanned": users_scanned,
        "users_vpn": users_vpn,
    }


def _classify_vpn_type_from_group(flows: List[dict], vpn_prob: float) -> str:
    """根据一组 flow 的特征推断 VPN 类型（启发式）"""
    if not flows:
        return "unknown_tunnel" if vpn_prob >= 0.85 else "normal"

    # 统计端口和协议分布
    from collections import Counter
    protos = Counter()
    dst_ports = Counter()
    app_ids = Counter()

    for f in flows:
        protos[str(f.get("protocol", "tcp")).lower()] += 1
        dst_ports[int(f.get("dst_port", 0) or 0)] += 1
        aid = str(f.get("app_id", "") or "").lower()
        if aid:
            app_ids[aid] += 1

    top_proto = protos.most_common(1)[0][0] if protos else "tcp"
    top_port = dst_ports.most_common(1)[0][0] if dst_ports else 0

    # 端口 + 协议 启发式
    if top_proto == "udp":
        if top_port == 1194:
            return "openvpn"
        if 51820 <= top_port <= 51830:
            return "wireguard"
        if top_port in (500, 4500):
            return "ipsec"
        if top_port == 1701:
            return "l2tp"

    if top_proto == "tcp":
        if top_port == 1194:
            return "openvpn_tcp"
        if top_port == 1723:
            return "pptp"

    # 基于 app_id 的启发式
    top_app = app_ids.most_common(1)[0][0] if app_ids else ""
    if "shadowsocks" in top_app or "ss-" in top_app:
        return "shadowsocks"
    if "trojan" in top_app:
        return "trojan"
    if "v2ray" in top_app or "vmess" in top_app:
        return "v2ray"
    if "wireguard" in top_app:
        return "wireguard"
    if "openvpn" in top_app:
        return "openvpn"
    if "hysteria" in top_app:
        return "hysteria"

    # 高概率但未识别
    if vpn_prob >= 0.85:
        return "unknown_tunnel"
    if vpn_prob >= 0.5:
        return "suspected_tunnel"

    return "normal"


__all__ = ["run_vpn_detection_batch", "DEFAULT_THRESHOLD", "BATCH_SIZE"]
