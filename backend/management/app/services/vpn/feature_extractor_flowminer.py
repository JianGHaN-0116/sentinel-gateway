"""
FlowMiner 52维特征提取器

从 ClickHouse flow_logs 行提取 FlowMiner GNN 模型所需的 52 维流统计特征。
特征字段与 flowminer_vpn_model/feature_schema.json 严格对齐。

与旧版 78 维提取器的区别：
- 52 维 vs 78 维，字段更精简
- 命名风格不同 (snake_case vs Title Case)
- 缺少 CICFlowMeter 特有的 bulk/subflow/ECE/CWE 字段
- 使用 StandardScaler (mean/std) 归一化，由 FlowMinerVPNDetector 内部完成
"""
from __future__ import annotations

import math
from typing import List

import numpy as np

# FlowMiner 52 维特征（与 feature_schema.json 完全一致）
FLOWMINER_FEATURES = [
    "duration", "total_packets_fwd", "total_packets_bwd",
    "total_bytes_fwd", "total_bytes_bwd", "packets_per_sec", "bytes_per_sec",
    "fwd_pkt_len_mean", "fwd_pkt_len_std", "fwd_pkt_len_min", "fwd_pkt_len_max",
    "bwd_pkt_len_mean", "bwd_pkt_len_std", "bwd_pkt_len_min", "bwd_pkt_len_max",
    "fwd_iat_mean", "fwd_iat_std", "fwd_iat_min", "fwd_iat_max",
    "bwd_iat_mean", "bwd_iat_std", "bwd_iat_min", "bwd_iat_max",
    "flow_bytes_per_sec", "flow_packets_per_sec",
    "fwd_bwd_pkt_ratio", "fwd_bwd_byte_ratio",
    "syn_count", "fin_count", "rst_count", "ack_count", "psh_count", "urg_count",
    "fwd_win_mean", "fwd_win_std", "bwd_win_mean", "bwd_win_std",
    "fwd_ttl_mean", "fwd_ttl_std", "bwd_ttl_mean", "bwd_ttl_std",
    "fwd_hdr_len_mean", "bwd_hdr_len_mean",
    "protocol", "src_port", "dst_port",
    "fwd_init_win_bytes", "bwd_init_win_bytes",
    "active_mean", "active_std", "idle_mean", "idle_std",
]

# 协议映射
_PROTO_MAP = {"tcp": 6, "udp": 17, "6": 6, "17": 17, "TCP": 6, "UDP": 17}

# FlowMiner 图构建需要 src_ip / dst_ip 字段（不在 52 维特征列中，但 flow dict 必须带）
_EXTRA_FLOWMINER_FIELDS = ["src_ip", "dst_ip", "label", "user_id", "device_id", "app_id"]


def extract_flowminer_features(flows: List[dict]) -> List[dict]:
    """
    从 flow_logs 行列表提取 FlowMiner 52 维特征。
    自动过滤广播/组播流量。

    返回: 每个 flow dict 包含全部 52 维特征 + src_ip/dst_ip（用于图构建）
    """
    if not flows:
        return []

    result: List[dict] = []
    for f in flows:
        if _is_broadcast_multicast(str(f.get("dst_ip", "") or "")):
            continue
        feat = _extract_flowminer_single(f)
        result.append(feat)
    return result


def extract_flowminer_features_nofilter(flows: List[dict]) -> List[dict]:
    """同 extract_flowminer_features，但不过滤广播/组播（用于单条 explain）。"""
    if not flows:
        return []
    return [_extract_flowminer_single(f) for f in flows]


def _is_broadcast_multicast(ip_str: str) -> bool:
    """判断 IP 是否为广播、多播或不应送入 VPN 检测模型的地址。"""
    if not ip_str:
        return False
    ip_str = ip_str.strip()
    # IPv4 limited broadcast
    if ip_str == "255.255.255.255":
        return True
    # IPv4 subnet-directed broadcast (ends with .255)
    if ip_str.endswith(".255"):
        return True
    # IPv4 multicast 224.0.0.0/4
    if ip_str[0:4] in (
        "224.", "225.", "226.", "227.", "228.", "229.",
        "230.", "231.", "232.", "233.", "234.", "235.",
        "236.", "237.", "238.", "239."
    ):
        return True
    # IPv6 multicast ff00::/8
    low = ip_str.lower()
    if low.startswith("ff0"):
        return True
    # Link-local IPv6
    if low.startswith("fe80:"):
        return True
    # Unspecified / loopback
    if ip_str in ("::", "::1", "0.0.0.0", "127.0.0.1"):
        return True
    return False


def _extract_flowminer_single(f: dict) -> dict:
    """从单条 flow_logs 行提取 FlowMiner 52 维特征"""
    proto_str = str(f.get("protocol", "6") or "6").lower()
    protocol = _PROTO_MAP.get(proto_str, 6)

    bytes_up = float(f.get("bytes_up", 0) or 0)
    bytes_down = float(f.get("bytes_down", 0) or 0)
    packets_up = float(f.get("packets_up", 0) or 0)
    packets_down = float(f.get("packets_down", 0) or 0)
    duration_ms = float(f.get("duration_ms", 0) or 0)
    src_port = int(f.get("src_port", 0) or 0)
    dst_port = int(f.get("dst_port", 0) or 0)

    total_bytes = bytes_up + bytes_down
    total_packets = packets_up + packets_down
    duration_s = duration_ms / 1000.0 if duration_ms > 0 else 0.001

    # 速率
    flow_bytes_per_sec = total_bytes / duration_s if duration_s > 0 else 0.0
    flow_packets_per_sec = total_packets / duration_s if duration_s > 0 else 0.0

    # 包长统计（近似：旁路模式仅有聚合数据）
    avg_pkt_len_up = bytes_up / packets_up if packets_up > 0 else 0.0
    avg_pkt_len_down = bytes_down / packets_down if packets_down > 0 else 0.0
    pkt_len_up_std = avg_pkt_len_up * 0.25  # 近似
    pkt_len_down_std = avg_pkt_len_down * 0.25
    pkt_len_up_min = max(avg_pkt_len_up * 0.3, 40) if packets_up > 0 else 40
    pkt_len_up_max = min(avg_pkt_len_up * 1.5, 1500) if packets_up > 0 else 1500
    pkt_len_down_min = max(avg_pkt_len_down * 0.3, 40) if packets_down > 0 else 40
    pkt_len_down_max = min(avg_pkt_len_down * 1.5, 1500) if packets_down > 0 else 1500

    # IAT 近似
    if total_packets > 1:
        avg_iat = duration_s / (total_packets - 1)
    else:
        avg_iat = duration_s

    fwd_iat_mean = avg_iat if packets_up > 1 else duration_s
    fwd_iat_std = fwd_iat_mean * 0.3
    fwd_iat_min = fwd_iat_mean * 0.05
    fwd_iat_max = fwd_iat_mean * 3.0

    bwd_iat_mean = avg_iat if packets_down > 1 else duration_s
    bwd_iat_std = bwd_iat_mean * 0.3
    bwd_iat_min = bwd_iat_mean * 0.05
    bwd_iat_max = bwd_iat_mean * 3.0

    # 比率
    fwd_bwd_pkt_ratio = packets_up / max(packets_down, 1)
    fwd_bwd_byte_ratio = bytes_up / max(bytes_down, 1)

    # TCP flag counts（近似）
    if protocol == 6:
        syn_count = 1.0
        ack_count = total_packets * 0.8
        psh_count = total_packets * 0.5
        fin_count = 1.0
        rst_count = 0.0
        urg_count = 0.0
    else:
        syn_count = ack_count = psh_count = fin_count = rst_count = urg_count = 0.0

    # TCP window（旁路模式不可得，填默认值）
    fwd_win_mean = 65535.0
    fwd_win_std = 0.0
    bwd_win_mean = 65535.0
    bwd_win_std = 0.0

    # TTL（旁路模式不可得）
    fwd_ttl_mean = 64.0
    fwd_ttl_std = 0.0
    bwd_ttl_mean = 64.0
    bwd_ttl_std = 0.0

    # Header length
    fwd_hdr_len_mean = 20.0 if protocol == 6 else 8.0
    bwd_hdr_len_mean = 20.0 if protocol == 6 else 8.0

    # Init window bytes
    fwd_init_win_bytes = float(min(bytes_up, 65535)) if packets_up > 0 else 0.0
    bwd_init_win_bytes = float(min(bytes_down, 65535)) if packets_down > 0 else 0.0

    # Active/Idle 近似
    active_mean = duration_s * 0.8
    active_std = duration_s * 0.15
    idle_mean = duration_s * 0.1
    idle_std = duration_s * 0.05

    feat = {
        "duration": duration_s,
        "total_packets_fwd": packets_up,
        "total_packets_bwd": packets_down,
        "total_bytes_fwd": bytes_up,
        "total_bytes_bwd": bytes_down,
        "packets_per_sec": flow_packets_per_sec,
        "bytes_per_sec": flow_bytes_per_sec,
        "fwd_pkt_len_mean": avg_pkt_len_up,
        "fwd_pkt_len_std": pkt_len_up_std,
        "fwd_pkt_len_min": pkt_len_up_min,
        "fwd_pkt_len_max": pkt_len_up_max,
        "bwd_pkt_len_mean": avg_pkt_len_down,
        "bwd_pkt_len_std": pkt_len_down_std,
        "bwd_pkt_len_min": pkt_len_down_min,
        "bwd_pkt_len_max": pkt_len_down_max,
        "fwd_iat_mean": fwd_iat_mean,
        "fwd_iat_std": fwd_iat_std,
        "fwd_iat_min": fwd_iat_min,
        "fwd_iat_max": fwd_iat_max,
        "bwd_iat_mean": bwd_iat_mean,
        "bwd_iat_std": bwd_iat_std,
        "bwd_iat_min": bwd_iat_min,
        "bwd_iat_max": bwd_iat_max,
        "flow_bytes_per_sec": flow_bytes_per_sec,
        "flow_packets_per_sec": flow_packets_per_sec,
        "fwd_bwd_pkt_ratio": fwd_bwd_pkt_ratio,
        "fwd_bwd_byte_ratio": fwd_bwd_byte_ratio,
        "syn_count": syn_count,
        "fin_count": fin_count,
        "rst_count": rst_count,
        "ack_count": ack_count,
        "psh_count": psh_count,
        "urg_count": urg_count,
        "fwd_win_mean": fwd_win_mean,
        "fwd_win_std": fwd_win_std,
        "bwd_win_mean": bwd_win_mean,
        "bwd_win_std": bwd_win_std,
        "fwd_ttl_mean": fwd_ttl_mean,
        "fwd_ttl_std": fwd_ttl_std,
        "bwd_ttl_mean": bwd_ttl_mean,
        "bwd_ttl_std": bwd_ttl_std,
        "fwd_hdr_len_mean": fwd_hdr_len_mean,
        "bwd_hdr_len_mean": bwd_hdr_len_mean,
        "protocol": float(protocol),
        "src_port": float(src_port),
        "dst_port": float(dst_port),
        "fwd_init_win_bytes": fwd_init_win_bytes,
        "bwd_init_win_bytes": bwd_init_win_bytes,
        "active_mean": active_mean,
        "active_std": active_std,
        "idle_mean": idle_mean,
        "idle_std": idle_std,
        # 图构建所需额外字段
        "src_ip": str(f.get("src_ip", "0.0.0.0") or "0.0.0.0"),
        "dst_ip": str(f.get("dst_ip", "0.0.0.0") or "0.0.0.0"),
        "label": 0,
        "user_id": str(f.get("user_id", "") or ""),
        "device_id": str(f.get("device_id", "") or ""),
        "app_id": str(f.get("app_id", "") or ""),
    }

    return feat
