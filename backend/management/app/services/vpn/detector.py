#!/usr/bin/env python3
"""
VPN 流量检测 — FlowMinerDetector 封装

加载 FlowMiner GNN 图神经网络模型（GATConv→GraphSAGE×2→IntegratedDecisionPooling），
提供基于时间窗口的图级 VPN 检测。
模型为二分类（VPN=1 / NonVPN=0），输入为 52 维流统计特征构成的交互图。

与旧版 LightGBM 检测器的区别：
- 图级分类：对整个窗口的流交互图进行推理，输出单一窗口级 VPN 概率
- 52 维特征（vs 旧版 78 维），使用 StandardScaler 归一化
- PyTorch + torch_geometric 推理，强制 CPU
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

# 52维特征列表（与 flowminer_model/feature_schema.json 一致）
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


class FlowMinerDetector:
    """FlowMiner GNN VPN 检测器（图级分类）"""

    def __init__(self, model_dir: Optional[str] = None):
        """
        Args:
            model_dir: 模型包目录路径。默认使用 ../flowminer_model/
        """
        if model_dir is None:
            model_dir = str(Path(__file__).resolve().parent / "flowminer_model")
        self.model_dir = model_dir
        self._detector = None

    @property
    def detector(self):
        """延迟加载（首次调用时初始化模型）"""
        if self._detector is None:
            from app.services.vpn.flowminer_service import FlowMinerVPNDetector
            self._detector = FlowMinerVPNDetector(
                model_dir=self.model_dir,
                device="cpu",
            )
        return self._detector

    def predict_window(
        self,
        flows: List[Dict],
        source: str = "window",
    ) -> Dict:
        """
        对一组 flow（通常是一个时间窗口内的全部流）进行图级 VPN 检测。

        Args:
            flows: 已提取 52 维特征的 flow dict 列表（需包含 src_ip, dst_ip）
            source: 来源标识（如 "user-zhangsan-3min"）

        Returns:
            {
                "source": str,
                "num_flows": int,
                "vpn_probability": float,
                "non_vpn_probability": float,
                "risk_level": str,
                "recommended_action": str,
                "predicted_label": str,
                "thresholds": dict,
            }
        """
        return self.detector.predict_flows(flows, source=source)

    def predict_by_user(
        self,
        flows: List[Dict],
        source_prefix: str = "batch",
    ) -> List[Dict]:
        """
        按 user_id 分组检测：每个用户的 flow 单独构建图并推理。

        Args:
            flows: 已提取 52 维特征的 flow dict 列表
            source_prefix: 来源前缀

        Returns:
            [{user_id, vpn_probability, risk_level, num_flows, ...}, ...]
        """
        from collections import defaultdict

        grouped: Dict[str, List[Dict]] = defaultdict(list)
        for f in flows:
            uid = str(f.get("user_id", "") or "").strip()
            if not uid:
                uid = "__unknown__"
            grouped[uid].append(f)

        results = []
        for uid, user_flows in grouped.items():
            report = self.detector.predict_flows(
                user_flows,
                source=f"{source_prefix}-user-{uid}",
            )
            results.append({
                "user_id": uid,
                "num_flows": report["num_flows"],
                "vpn_probability": report["vpn_probability"],
                "risk_level": report["risk_level"],
                "predicted_label": report["predicted_label"],
                "recommended_action": report["recommended_action"],
                "raw_report": report,
            })
        return results

    def health_check(self) -> Dict:
        """健康检查"""
        return self.detector.health_check()


# ─── 单例 ─────────────────────────────────────────────────────────
_detector: Optional[FlowMinerDetector] = None


def get_detector() -> FlowMinerDetector:
    """获取 FlowMinerDetector 单例"""
    global _detector
    if _detector is None:
        _detector = FlowMinerDetector()
    return _detector


# 兼容旧接口：VPN_FEATURES 别名
VPN_FEATURES = FLOWMINER_FEATURES
VPNDetector = FlowMinerDetector  # 兼容旧引用
