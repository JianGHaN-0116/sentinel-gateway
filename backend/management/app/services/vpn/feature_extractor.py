"""
VPN 特征提取器 — 从 ClickHouse flow_logs 计算 78 维流级统计特征

输入：ClickHouse flow_logs 中的原始 flow 数据
输出：78 维特征 DataFrame（与训练时特征对齐）
"""
from __future__ import annotations

import math
from typing import List, Optional

import numpy as np
import pandas as pd

# 旧版 78 维特征列表（LightGBM 用，保留用于 /explain 接口兼容）
_LEGACY_VPN_FEATURES = [
    "Protocol", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]

# 协议映射: ClickHouse protocol string → 数字 (6=TCP, 17=UDP)
_PROTO_MAP = {"tcp": 6, "udp": 17, "6": 6, "17": 17, "TCP": 6, "UDP": 17}
_DEFAULT_FEATURES = {f: 0.0 for f in _LEGACY_VPN_FEATURES}


def extract_features_from_flows(flows: List[dict]) -> pd.DataFrame:
    """
    从 flow_logs 行列表提取 78 维特征。

    每行至少包含:
        protocol, bytes_up, bytes_down, packets_up, packets_down,
        duration_ms, src_port, dst_port

    返回: DataFrame with VPN_FEATURES columns
    """
    if not flows:
        return pd.DataFrame(columns=_LEGACY_VPN_FEATURES)

    rows = []
    for f in flows:
        feat = _extract_single(f)
        rows.append(feat)

    df = pd.DataFrame(rows)
    # 确保所有 78 列都存在
    for col in _LEGACY_VPN_FEATURES:
        if col not in df.columns:
            df[col] = 0.0
    return df[_LEGACY_VPN_FEATURES]


def _extract_single(f: dict) -> dict:
    """从单条 flow 提取 78 维特征"""
    proto_str = str(f.get("protocol", "6") or "6").lower()
    protocol = _PROTO_MAP.get(proto_str, 6)

    bytes_up = float(f.get("bytes_up", 0) or 0)
    bytes_down = float(f.get("bytes_down", 0) or 0)
    packets_up = float(f.get("packets_up", 0) or 0)
    packets_down = float(f.get("packets_down", 0) or 0)
    duration_ms = float(f.get("duration_ms", 0) or 0)

    total_bytes = bytes_up + bytes_down
    total_packets = packets_up + packets_down
    duration_s = duration_ms / 1000.0 if duration_ms > 0 else 0.001  # min 1ms

    # 速率
    flow_bytes_per_s = total_bytes / duration_s if duration_s > 0 else 0.0
    flow_packets_per_s = total_packets / duration_s if duration_s > 0 else 0.0
    fwd_packets_per_s = packets_up / duration_s if duration_s > 0 else 0.0
    bwd_packets_per_s = packets_down / duration_s if duration_s > 0 else 0.0

    # 包长统计 (近似: 用平均包长代替分布)
    avg_pkt_len_up = bytes_up / packets_up if packets_up > 0 else 0.0
    avg_pkt_len_down = bytes_down / packets_down if packets_down > 0 else 0.0
    avg_pkt_len = total_bytes / total_packets if total_packets > 0 else 0.0

    # 假设最小包长 40 字节, 用平均作为最大/最小估计
    min_pkt_len = min(avg_pkt_len_up if packets_up > 0 else 40, avg_pkt_len_down if packets_down > 0 else 40)
    max_pkt_len = max(avg_pkt_len_up, avg_pkt_len_down)
    pkt_len_std = abs(avg_pkt_len_up - avg_pkt_len_down) / 2  # 近似标准差
    pkt_len_var = pkt_len_std ** 2

    # IAT (Inter-Arrival Time) 近似
    # 假设包均匀分布: avg IAT = duration / (total_packets - 1)
    if total_packets > 1:
        avg_iat = duration_s / (total_packets - 1)
    else:
        avg_iat = duration_s

    flow_iat_mean = avg_iat
    flow_iat_std = avg_iat * 0.3  # 近似
    flow_iat_max = avg_iat * 3.0
    flow_iat_min = avg_iat * 0.1

    if packets_up > 1:
        fwd_iat_total = duration_s * (packets_up / total_packets) if total_packets > 0 else duration_s
        fwd_iat_mean = fwd_iat_total / (packets_up - 1)
    else:
        fwd_iat_total = duration_s
        fwd_iat_mean = duration_s

    fwd_iat_std = fwd_iat_mean * 0.3
    fwd_iat_max = fwd_iat_mean * 3.0
    fwd_iat_min = fwd_iat_mean * 0.05

    if packets_down > 1:
        bwd_iat_total = duration_s * (packets_down / total_packets) if total_packets > 0 else duration_s
        bwd_iat_mean = bwd_iat_total / (packets_down - 1)
    else:
        bwd_iat_total = duration_s
        bwd_iat_mean = duration_s

    bwd_iat_std = bwd_iat_mean * 0.3
    bwd_iat_max = bwd_iat_mean * 3.0
    bwd_iat_min = bwd_iat_mean * 0.05

    # Flag counts (TCP only)
    if protocol == 6:
        syn_count = 1.0
        ack_count = total_packets * 0.8
        psh_count = total_packets * 0.5
        fin_count = 1.0
        rst_count = 0.0
        urg_count = 0.0
        cwe_count = 0.0
        ece_count = 0.0
    else:
        syn_count = ack_count = psh_count = fin_count = rst_count = urg_count = cwe_count = ece_count = 0.0

    # Header length (TCP=20/IP, UDP=8/IP)
    fwd_header_len = 40.0 if protocol == 6 else 28.0
    bwd_header_len = 40.0 if protocol == 6 else 28.0

    # Down/Up ratio
    down_up_ratio = bytes_down / bytes_up if bytes_up > 0 else 0.0

    # Segment size (avg per-packet payload)
    seg_size_fwd = avg_pkt_len_up - 40 if protocol == 6 else avg_pkt_len_up - 28
    seg_size_bwd = avg_pkt_len_down - 40 if protocol == 6 else avg_pkt_len_down - 28

    # Bulk stats (approximate — no bulk tracking in mirror mode)
    fwd_bytes_per_bulk = bytes_up
    fwd_pkts_per_bulk = packets_up
    fwd_bulk_rate = fwd_packets_per_s
    bwd_bytes_per_bulk = bytes_down
    bwd_pkts_per_bulk = packets_down
    bwd_bulk_rate = bwd_packets_per_s

    # Subflow
    subflow_fwd_pkts = packets_up
    subflow_fwd_bytes = bytes_up
    subflow_bwd_pkts = packets_down
    subflow_bwd_bytes = bytes_down

    # Init window bytes (approximate: first packet size)
    init_win_fwd = min(bytes_up, 65535) if packets_up > 0 else 0
    init_win_bwd = min(bytes_down, 65535) if packets_down > 0 else 0

    # Active/Idle (approximate: active = flow duration, idle = gaps between flows)
    active_mean = duration_s * 0.8
    active_std = duration_s * 0.1
    active_max = duration_s
    active_min = duration_s * 0.5
    idle_mean = duration_s * 0.1
    idle_std = duration_s * 0.05
    idle_max = duration_s * 0.2
    idle_min = 0.0

    feat = {
        "Protocol": float(protocol),
        "Flow Duration": float(duration_ms * 1000),  # 微秒 (CICFlowMeter convention)
        "Total Fwd Packets": float(packets_up),
        "Total Backward Packets": float(packets_down),
        "Total Length of Fwd Packets": float(bytes_up),
        "Total Length of Bwd Packets": float(bytes_down),
        "Fwd Packet Length Max": float(max(avg_pkt_len_up, 40)),
        "Fwd Packet Length Min": float(min(avg_pkt_len_up, 1500)),
        "Fwd Packet Length Mean": float(avg_pkt_len_up),
        "Fwd Packet Length Std": float(pkt_len_std),
        "Bwd Packet Length Max": float(max(avg_pkt_len_down, 40)),
        "Bwd Packet Length Min": float(min(avg_pkt_len_down, 1500)),
        "Bwd Packet Length Mean": float(avg_pkt_len_down),
        "Bwd Packet Length Std": float(pkt_len_std),
        "Flow Bytes/s": float(flow_bytes_per_s),
        "Flow Packets/s": float(flow_packets_per_s),
        "Flow IAT Mean": float(flow_iat_mean * 1e6),  # 微秒
        "Flow IAT Std": float(flow_iat_std * 1e6),
        "Flow IAT Max": float(flow_iat_max * 1e6),
        "Flow IAT Min": float(flow_iat_min * 1e6),
        "Fwd IAT Total": float(fwd_iat_total * 1e6),
        "Fwd IAT Mean": float(fwd_iat_mean * 1e6),
        "Fwd IAT Std": float(fwd_iat_std * 1e6),
        "Fwd IAT Max": float(fwd_iat_max * 1e6),
        "Fwd IAT Min": float(fwd_iat_min * 1e6),
        "Bwd IAT Total": float(bwd_iat_total * 1e6),
        "Bwd IAT Mean": float(bwd_iat_mean * 1e6),
        "Bwd IAT Std": float(bwd_iat_std * 1e6),
        "Bwd IAT Max": float(bwd_iat_max * 1e6),
        "Bwd IAT Min": float(bwd_iat_min * 1e6),
        "Fwd PSH Flags": float(psh_count if packets_up > 0 else 0),
        "Bwd PSH Flags": float(psh_count if packets_down > 0 else 0),
        "Fwd URG Flags": 0.0,
        "Bwd URG Flags": 0.0,
        "Fwd Header Length": float(fwd_header_len * packets_up),
        "Bwd Header Length": float(bwd_header_len * packets_down),
        "Fwd Packets/s": float(fwd_packets_per_s),
        "Bwd Packets/s": float(bwd_packets_per_s),
        "Min Packet Length": float(min_pkt_len),
        "Max Packet Length": float(max_pkt_len),
        "Packet Length Mean": float(avg_pkt_len),
        "Packet Length Std": float(pkt_len_std),
        "Packet Length Variance": float(pkt_len_var),
        "FIN Flag Count": float(fin_count),
        "SYN Flag Count": float(syn_count),
        "RST Flag Count": float(rst_count),
        "PSH Flag Count": float(psh_count),
        "ACK Flag Count": float(ack_count),
        "URG Flag Count": float(urg_count),
        "CWE Flag Count": float(cwe_count),
        "ECE Flag Count": float(ece_count),
        "Down/Up Ratio": float(down_up_ratio),
        "Average Packet Size": float(avg_pkt_len),
        "Avg Fwd Segment Size": float(max(seg_size_fwd, 0)),
        "Avg Bwd Segment Size": float(max(seg_size_bwd, 0)),
        "Fwd Header Length.1": float(fwd_header_len),
        "Fwd Avg Bytes/Bulk": float(fwd_bytes_per_bulk),
        "Fwd Avg Packets/Bulk": float(fwd_pkts_per_bulk),
        "Fwd Avg Bulk Rate": float(fwd_bulk_rate),
        "Bwd Avg Bytes/Bulk": float(bwd_bytes_per_bulk),
        "Bwd Avg Packets/Bulk": float(bwd_pkts_per_bulk),
        "Bwd Avg Bulk Rate": float(bwd_bulk_rate),
        "Subflow Fwd Packets": float(subflow_fwd_pkts),
        "Subflow Fwd Bytes": float(subflow_fwd_bytes),
        "Subflow Bwd Packets": float(subflow_bwd_pkts),
        "Subflow Bwd Bytes": float(subflow_bwd_bytes),
        "Init_Win_bytes_forward": float(init_win_fwd),
        "Init_Win_bytes_backward": float(init_win_bwd),
        "act_data_pkt_fwd": float(packets_up),
        "min_seg_size_forward": float(max(seg_size_fwd, 0)),
        "Active Mean": float(active_mean * 1e6),
        "Active Std": float(active_std * 1e6),
        "Active Max": float(active_max * 1e6),
        "Active Min": float(active_min * 1e6),
        "Idle Mean": float(idle_mean * 1e6),
        "Idle Std": float(idle_std * 1e6),
        "Idle Max": float(idle_max * 1e6),
        "Idle Min": float(idle_min * 1e6),
    }

    return feat
