"""
Tor 流量检测服务 — DF 1D-CNN 模型

模型架构：DF (Deep Fingerprinting) — 4 层 ConvBlock + 2 层全连接分类器
输入：pcap 文件 → 五元组会话提取 → 方向-时间序列 → 固定长度方向特征 (seq=5000)
输出：每个会话的二分类结果 (0=正常, 1=Tor) + 会话元数据 (MAC/IP/端口/协议)

与 VPN 检测一样，此服务运行在 Management API 侧，由后台调度器定期触发。
"""
from __future__ import annotations

import logging
import os
import time
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ─── 默认参数 ────────────────────────────────────────────────────────
DEFAULT_SEQ_LEN = 5000       # 模型输入序列长度
DEFAULT_TIME_THRESHOLD = 30.0  # 会话超时间隔 (秒)
DEFAULT_MIN_PACKETS = 5        # 会话最少包数（5000包窗口中每个流包含的包很少）
DEFAULT_BATCH_SIZE = 256       # 推理批大小

# 标签映射
LABEL_MAP = {0: "normal", 1: "tor"}


class TorDetector:
    """DF 1D-CNN Tor 流量检测器。

    封装 pcap 解析 + 会话提取 + 模型推理全流程。
    使用 Scapy 流式解析 pcap（低内存占用），PyTorch 进行批量推理。
    """

    def __init__(
        self,
        model_path: str,
        seq_len: int = DEFAULT_SEQ_LEN,
        time_threshold: float = DEFAULT_TIME_THRESHOLD,
        min_packets: int = DEFAULT_MIN_PACKETS,
        batch_size: int = DEFAULT_BATCH_SIZE,
        device: Optional[str] = None,
    ):
        self.model_path = model_path
        self.seq_len = seq_len
        self.time_threshold = time_threshold
        self.min_packets = min_packets
        self.batch_size = batch_size
        self.device = device or ("cuda" if _torch_available() and _torch_cuda_available() else "cpu")
        self._model = None
        self._torch = None

    def _ensure_model(self):
        """延迟加载 PyTorch 模型（避免 import 阻塞启动）。"""
        if self._model is not None:
            return
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Tor model weights not found: {self.model_path}")

        try:
            import torch
            self._torch = torch
        except ImportError:
            raise ImportError("PyTorch is required for Tor detection. Install with: pip install torch")

        from app.services.tor.model.DF import DF
        model = DF(num_classes=2)
        model.load_state_dict(
            torch.load(self.model_path, map_location=self.device, weights_only=True)
        )
        model.to(self.device)
        model.eval()
        self._model = model
        logger.info("Tor DF model loaded (device=%s, seq_len=%d)", self.device, self.seq_len)

    # ─── pcap 解析 ───────────────────────────────────────────────────

    def extract_sessions(self, pcap_path: str) -> Tuple[List[List[float]], List[dict]]:
        """从 pcap 文件提取会话方向-时间序列及会话元数据。

        使用 Scapy 流式读取，按五元组切分会话。
        每个会话输出一个带符号的相对时间列表：
        - 正向包 (A→B): +relative_time
        - 反向包 (B→A): -relative_time

        Returns:
            (sequences, metadata)
            sequences: 会话列表，每个会话是 float 列表（首元素 0.0）。
            metadata: 每个会话的元数据 [{src_ip, dst_ip, src_port, dst_port,
                       protocol, src_mac, dst_mac}, ...]
            少于 min_packets 个包的会话被丢弃。
        """
        try:
            from scapy.utils import PcapReader
            from scapy.layers.l2 import Ether
            from scapy.layers.inet import IP, TCP, UDP
        except ImportError:
            raise ImportError("Scapy is required for pcap parsing. Install with: pip install scapy")

        if not os.path.exists(pcap_path):
            logger.warning("Pcap file not found: %s", pcap_path)
            return [], []

        active_sessions: dict = {}
        final_sessions: list = []
        final_metadata: list = []
        total_pkts = 0
        discarded = 0

        start_wall = time.time()
        logger.info("Parsing pcap: %s", pcap_path)

        with PcapReader(pcap_path) as reader:
            for pkt in reader:
                if IP not in pkt:
                    continue

                total_pkts += 1

                sk, direction_sign = _get_session_key(pkt)
                if sk is None:
                    continue

                current_time = float(pkt.time)

                # 提取 MAC
                src_mac = _get_src_mac(pkt)
                dst_mac = _get_dst_mac(pkt)

                if sk in active_sessions:
                    session = active_sessions[sk]
                    if current_time - session["last_time"] > self.time_threshold:
                        # 超时 → 旧会话完成
                        if len(session["packets"]) >= self.min_packets:
                            final_sessions.append(session["packets"])
                            final_metadata.append(session["meta"])
                        else:
                            discarded += 1
                        # 新会话从当前包开始
                        active_sessions[sk] = {
                            "last_time": current_time,
                            "start_time": current_time,
                            "packets": [0.0],
                            "meta": {
                                "src_ip": sk[0],
                                "dst_ip": sk[1],
                                "src_port": sk[2],
                                "dst_port": sk[3],
                                "protocol": "tcp" if sk[4] == 6 else "udp" if sk[4] == 17 else "other",
                                "src_mac": src_mac,
                                "dst_mac": dst_mac,
                            },
                        }
                    else:
                        rel_time = current_time - session["start_time"]
                        signed_time = direction_sign * rel_time
                        if signed_time == 0.0:
                            signed_time = 0.0
                        session["packets"].append(round(signed_time, 2))
                        session["last_time"] = current_time
                else:
                    active_sessions[sk] = {
                        "last_time": current_time,
                        "start_time": current_time,
                        "packets": [0.0],
                        "meta": {
                            "src_ip": sk[0],
                            "dst_ip": sk[1],
                            "src_port": sk[2],
                            "dst_port": sk[3],
                            "protocol": "tcp" if sk[4] == 6 else "udp" if sk[4] == 17 else "other",
                            "src_mac": src_mac,
                            "dst_mac": dst_mac,
                        },
                    }

        # 处理剩余活跃会话
        for session in active_sessions.values():
            if len(session["packets"]) >= self.min_packets:
                final_sessions.append(session["packets"])
                final_metadata.append(session["meta"])
            else:
                discarded += 1

        elapsed = time.time() - start_wall
        logger.info(
            "Pcap parsed: pkts=%d sessions=%d discarded=%d elapsed=%.1fs",
            total_pkts, len(final_sessions), discarded, elapsed,
        )
        return final_sessions, final_metadata

    # ─── 模型推理 ────────────────────────────────────────────────────

    def predict(self, sessions: List[List[float]], metadata: List[dict]) -> List[dict]:
        """对会话列表运行 DF 模型推理。

        DF 模型输出 raw logits → argmax 得到二分类结果（0=正常, 1=Tor）。
        模型本身不产生置信度分数。

        Args:
            sessions: extract_sessions() 输出的序列
            metadata: extract_sessions() 输出的元数据

        Returns:
            结果列表，每个元素合并了预测结果和会话元数据。
        """
        if not sessions:
            return []

        self._ensure_model()

        # 方向特征转换 + 长度对齐
        X_processed = []
        for seq in sessions:
            seq_dir = [1.0 if val >= 0 else -1.0 for val in seq]
            if len(seq_dir) >= self.seq_len:
                X_processed.append(seq_dir[: self.seq_len])
            else:
                X_processed.append(seq_dir + [0.0] * (self.seq_len - len(seq_dir)))

        X_tensor = self._torch.tensor(X_processed, dtype=self._torch.float32)
        dataset = self._torch.utils.data.TensorDataset(X_tensor)
        loader = self._torch.utils.data.DataLoader(
            dataset, batch_size=self.batch_size, shuffle=False
        )

        all_preds = []

        with self._torch.no_grad():
            for batch in loader:
                batch_x = batch[0].to(self.device)
                if len(batch_x.shape) == 2:
                    batch_x = batch_x.unsqueeze(1)
                outputs = self._model(batch_x)
                # DF 模型: raw logits → argmax 得到类别 (0 或 1)
                _, preds = self._torch.max(outputs, dim=1)
                all_preds.extend(preds.cpu().numpy().tolist())

        results = []
        for i, pred in enumerate(all_preds):
            meta = metadata[i] if i < len(metadata) else {}
            results.append({
                "sample_index": i,
                "prediction": int(pred),
                "label": LABEL_MAP.get(int(pred), "unknown"),
                "src_ip": meta.get("src_ip", ""),
                "dst_ip": meta.get("dst_ip", ""),
                "src_port": meta.get("src_port", 0),
                "dst_port": meta.get("dst_port", 0),
                "protocol": meta.get("protocol", ""),
                "src_mac": meta.get("src_mac", ""),
                "dst_mac": meta.get("dst_mac", ""),
            })
        return results

    # ─── 便捷方法 ─────────────────────────────────────────────────────

    def run(self, pcap_path: str) -> dict:
        """完整的 pcap → 检测 流水线。

        Returns:
            {"pcap_path": str, "total_sessions": int, "tor_sessions": int,
             "normal_sessions": int, "results": list (含 MAC/IP), "elapsed_ms": float}
        """
        t0 = time.time()
        sequences, metadata = self.extract_sessions(pcap_path)
        results = self.predict(sequences, metadata)
        elapsed = (time.time() - t0) * 1000

        tor_count = sum(1 for r in results if r["prediction"] == 1)
        normal_count = sum(1 for r in results if r["prediction"] == 0)

        return {
            "pcap_path": pcap_path,
            "total_sessions": len(results),
            "tor_sessions": tor_count,
            "normal_sessions": normal_count,
            "results": results,
            "elapsed_ms": round(elapsed, 1),
        }


# ─── 全局单例 ─────────────────────────────────────────────────────────

_detector: Optional[TorDetector] = None


def get_detector(
    model_path: Optional[str] = None,
    **kwargs,
) -> TorDetector:
    """获取全局 TorDetector 单例。首次调用时初始化模型。"""
    global _detector
    if _detector is None:
        if model_path is None:
            model_path = os.path.join(
                os.path.dirname(__file__), "model", "max_f1.pth"
            )
        _detector = TorDetector(model_path=model_path, **kwargs)
    return _detector


def run_tor_detection(
    pcap_path: str,
    model_path: Optional[str] = None,
    **kwargs,
) -> dict:
    """便捷函数：对单个 pcap 文件执行 Tor 检测。"""
    detector = get_detector(model_path=model_path, **kwargs)
    return detector.run(pcap_path)


# ─── 辅助函数 ──────────────────────────────────────────────────────────

def _get_session_key(pkt) -> Tuple[Optional[tuple], Optional[float]]:
    """从 Scapy 包提取五元组会话 Key 和方向符号。

    Returns:
        (key_tuple, direction_sign)
        key_tuple: (ip_smaller, ip_larger, port_smaller, port_larger, proto)
        direction_sign: 1.0 (正向) or -1.0 (反向)
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP
    except ImportError:
        return None, None

    if IP not in pkt:
        return None, None

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto = pkt[IP].proto

    if proto == 6 and TCP in pkt:
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif proto == 17 and UDP in pkt:
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    else:
        src_port, dst_port = 0, 0

    # 排序保证双向流量共享同一 Key
    if (src_ip, src_port) > (dst_ip, dst_port):
        return (dst_ip, src_ip, dst_port, src_port, proto), -1.0
    else:
        return (src_ip, dst_ip, src_port, dst_port, proto), 1.0


def _get_src_mac(pkt) -> str:
    """从 Scapy 包提取源 MAC 地址。"""
    try:
        from scapy.layers.l2 import Ether
        if Ether in pkt:
            from scapy.layers.l2 import Ether as EtherCls
            return pkt[EtherCls].src or ""
    except ImportError:
        pass
    return ""


def _get_dst_mac(pkt) -> str:
    """从 Scapy 包提取目标 MAC 地址。"""
    try:
        from scapy.layers.l2 import Ether
        if Ether in pkt:
            from scapy.layers.l2 import Ether as EtherCls
            return pkt[EtherCls].dst or ""
    except ImportError:
        pass
    return ""


def _torch_available() -> bool:
    try:
        import torch
        return True
    except ImportError:
        return False


def _torch_cuda_available() -> bool:
    try:
        import torch
        return torch.cuda.is_available()
    except ImportError:
        return False
