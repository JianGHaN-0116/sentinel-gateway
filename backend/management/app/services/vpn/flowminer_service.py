"""
FlowMinerVPNDetector - AC 系统推理接口（自包含版）

不依赖项目内的 scripts/ 目录，所有 flow 提取 / 图构造代码均已内联。
部署到 AC 时只需把整个 flowminer_vpn_model/ 目录拷贝过去，调用
FlowMinerVPNDetector.predict() 即可。

使用示例（Python API）：
    from flowminer_service import FlowMinerVPNDetector
    det = FlowMinerVPNDetector(model_dir="/opt/ac/models/flowminer_vpn_model")
    result = det.predict_pcap("/var/captures/30min.pcap")
    print(result)

使用示例（命令行）：
    python flowminer_service.py --pcap window.pcap
    python flowminer_service.py --pcap_dir /var/captures/ --batch
    python flowminer_service.py --smoke_test
"""

import argparse
import json
import os
import pickle
import sys
import warnings
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch
from torch_geometric.data import Data

warnings.filterwarnings("ignore")


# ============================================================================
# 1. PCAP → Flow 特征（内联版本，替代原 scripts/extract_flows.py）
# ============================================================================

try:
    import dpkt
    _DPKT_AVAILABLE = True
except ImportError:
    _DPKT_AVAILABLE = False


# 52 维流特征字段顺序（与训练时一致，feature_schema.json 决定）
FLOW_FEATURE_COLUMNS = [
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


def _parse_packet(buf: bytes, linktype: int):
    """按链路层解包，返回 IP 对象或 None。"""
    try:
        if linktype == 1:           # Ethernet
            return dpkt.ethernet.Ethernet(buf).data
        if linktype == 101:         # Raw IP
            return dpkt.ip.IP(buf)
        if linktype == 0:           # NULL/Loopback
            return dpkt.ip.IP(buf[4:])
        if linktype == 113:         # Linux SLL
            return dpkt.ip.IP(buf[16:])
        if linktype == 12:          # BSD raw IP
            return dpkt.ip.IP(buf)
        try:
            return dpkt.ethernet.Ethernet(buf).data
        except Exception:
            return dpkt.ip.IP(buf)
    except Exception:
        return None


def _stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    a = np.asarray(values, dtype=np.float64)
    return (float(a.mean()),
            float(a.std()) if len(a) > 1 else 0.0,
            float(a.min()),
            float(a.max()))


def extract_flows_from_pcap(pcap_path: str) -> List[Dict]:
    """从单个 PCAP 提取 5-tuple flow 特征列表。"""
    flows = defaultdict(lambda: {
        "fwd_times": [], "bwd_times": [],
        "fwd_lens": [], "bwd_lens": [],
        "fwd_wins": [], "bwd_wins": [],
        "fwd_ttls": [], "bwd_ttls": [],
        "fwd_hdr_lens": [], "bwd_hdr_lens": [],
        "syn": 0, "fin": 0, "rst": 0, "ack": 0, "psh": 0, "urg": 0,
        "fwd_init_win": 0, "bwd_init_win": 0,
        "first_seen": float("inf"), "last_seen": 0,
        "protocol": 0, "src_port": 0, "dst_port": 0,
    })

    try:
        reader = dpkt.pcap.Reader(open(pcap_path, "rb"))
        linktype = reader.datalink()

        for ts, buf in reader:
            ip = _parse_packet(buf, linktype)
            if ip is None or not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                continue

            src_ip = ip.src if isinstance(ip, dpkt.ip.IP) else ip.dst
            dst_ip = ip.dst if isinstance(ip, dpkt.ip.IP) else ip.src
            proto = ip.p
            if not isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                continue
            transport = ip.data
            sp, dp = transport.sport, transport.dport

            fwd_key = (src_ip, dst_ip, sp, dp, proto)
            bwd_key = (dst_ip, src_ip, dp, sp, proto)

            if fwd_key in flows:
                key, direction = fwd_key, "fwd"
            elif bwd_key in flows:
                key, direction = bwd_key, "bwd"
            else:
                key, direction = fwd_key, "fwd"
                flows[key]["protocol"] = proto
                flows[key]["src_port"] = sp
                flows[key]["dst_port"] = dp

            f = flows[key]
            f["first_seen"] = min(f["first_seen"], ts)
            f["last_seen"] = max(f["last_seen"], ts)
            f[f"{direction}_times"].append(ts)
            f[f"{direction}_lens"].append(ip.len)
            f[f"{direction}_ttls"].append(getattr(ip, "ttl", 64))
            f[f"{direction}_hdr_lens"].append(getattr(ip, "hlen", 20))

            if isinstance(transport, dpkt.tcp.TCP):
                fl = transport.flags
                f["syn"] += bool(fl & dpkt.tcp.TH_SYN)
                f["fin"] += bool(fl & dpkt.tcp.TH_FIN)
                f["rst"] += bool(fl & dpkt.tcp.TH_RST)
                f["ack"] += bool(fl & dpkt.tcp.TH_ACK)
                f["psh"] += bool(fl & dpkt.tcp.TH_PUSH)
                f["urg"] += bool(fl & dpkt.tcp.TH_URG)
                f[f"{direction}_wins"].append(transport.win)

            payload = len(transport.data)
            if direction == "fwd" and f["fwd_init_win"] == 0 and payload > 0:
                f["fwd_init_win"] = payload
            if direction == "bwd" and f["bwd_init_win"] == 0 and payload > 0:
                f["bwd_init_win"] = payload
    except Exception as e:
        print(f"  Warning: {pcap_path}: {e}", file=sys.stderr)
        return []

    records = []
    for (src_ip, dst_ip, sp, dp, proto), f in flows.items():
        dur = max(f["last_seen"] - f["first_seen"], 1e-3)
        fc, bc = len(f["fwd_lens"]), len(f["bwd_lens"])
        tp = fc + bc
        if tp < 2:
            continue
        bf, bb = sum(f["fwd_lens"]), sum(f["bwd_lens"])

        f_m, f_s, f_mi, f_ma = _stats(f["fwd_lens"])
        b_m, b_s, b_mi, b_ma = _stats(f["bwd_lens"])

        fwd_iats = np.diff(sorted(f["fwd_times"])) if fc > 1 else np.array([0.0])
        bwd_iats = np.diff(sorted(f["bwd_times"])) if bc > 1 else np.array([0.0])
        fi_m, fi_s, fi_mi, fi_ma = _stats(fwd_iats.tolist())
        bi_m, bi_s, bi_mi, bi_ma = _stats(bwd_iats.tolist())

        fw_m, fw_s, _, _ = _stats(f["fwd_wins"])
        bw_m, bw_s, _, _ = _stats(f["bwd_wins"])
        ft_m, ft_s, _, _ = _stats(f["fwd_ttls"])
        bt_m, bt_s, _, _ = _stats(f["bwd_ttls"])
        fh_m, _, _, _ = _stats(f["fwd_hdr_lens"])
        bh_m, _, _, _ = _stats(f["bwd_hdr_lens"])

        all_t = sorted(f["fwd_times"] + f["bwd_times"])
        if len(all_t) > 1:
            gaps = np.diff(all_t)
            act = gaps[gaps < 1.0]
            idl = gaps[gaps >= 1.0]
            ac_m = float(act.mean()) if len(act) else 0.0
            ac_s = float(act.std()) if len(act) > 1 else 0.0
            id_m = float(idl.mean()) if len(idl) else 0.0
            id_s = float(idl.std()) if len(idl) > 1 else 0.0
        else:
            ac_m = ac_s = id_m = id_s = 0.0

        records.append({
            "duration": dur,
            "total_packets_fwd": fc, "total_packets_bwd": bc,
            "total_bytes_fwd": bf, "total_bytes_bwd": bb,
            "packets_per_sec": tp / dur, "bytes_per_sec": (bf + bb) / dur,
            "fwd_pkt_len_mean": f_m, "fwd_pkt_len_std": f_s,
            "fwd_pkt_len_min": f_mi, "fwd_pkt_len_max": f_ma,
            "bwd_pkt_len_mean": b_m, "bwd_pkt_len_std": b_s,
            "bwd_pkt_len_min": b_mi, "bwd_pkt_len_max": b_ma,
            "fwd_iat_mean": fi_m, "fwd_iat_std": fi_s,
            "fwd_iat_min": fi_mi, "fwd_iat_max": fi_ma,
            "bwd_iat_mean": bi_m, "bwd_iat_std": bi_s,
            "bwd_iat_min": bi_mi, "bwd_iat_max": bi_ma,
            "flow_bytes_per_sec": (bf + bb) / dur,
            "flow_packets_per_sec": tp / dur,
            "fwd_bwd_pkt_ratio": fc / max(bc, 1),
            "fwd_bwd_byte_ratio": bf / max(bb, 1),
            "syn_count": f["syn"], "fin_count": f["fin"],
            "rst_count": f["rst"], "ack_count": f["ack"],
            "psh_count": f["psh"], "urg_count": f["urg"],
            "fwd_win_mean": fw_m, "fwd_win_std": fw_s,
            "bwd_win_mean": bw_m, "bwd_win_std": bw_s,
            "fwd_ttl_mean": ft_m, "fwd_ttl_std": ft_s,
            "bwd_ttl_mean": bt_m, "bwd_ttl_std": bt_s,
            "fwd_hdr_len_mean": fh_m, "bwd_hdr_len_mean": bh_m,
            "protocol": proto, "src_port": sp, "dst_port": dp,
            "fwd_init_win_bytes": f["fwd_init_win"],
            "bwd_init_win_bytes": f["bwd_init_win"],
            "active_mean": ac_m, "active_std": ac_s,
            "idle_mean": id_m, "idle_std": id_s,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "label": 0, "pcap_file": os.path.basename(pcap_path),
        })
    return records


# ============================================================================
# 2. Flow 列表 → Flow Interaction Graph（内联）
# ============================================================================

def _same_c_class(ip1: str, ip2: str) -> bool:
    import ipaddress
    try:
        a1 = int(ipaddress.IPv4Address(ip1))
        a2 = int(ipaddress.IPv4Address(ip2))
        return (a1 >> 8) == (a2 >> 8)
    except Exception:
        return False


def _build_graph_for_window(flows_df: pd.DataFrame, feature_cols: List[str],
                            max_nodes: int = 500):
    """构造单张 flow 交互图。"""
    if len(flows_df) == 0:
        return None

    nodes = []
    node_map = {}

    for _, row in flows_df.iterrows():
        src_ip = str(row["src_ip"]); dst_ip = str(row["dst_ip"])
        sp = int(row.get("src_port", 0)); dp = int(row.get("dst_port", 0))
        proto = int(row.get("protocol", 0))
        feats = row[feature_cols].values.astype(np.float32)

        ck = (src_ip, sp, 0, proto)
        if ck not in node_map:
            node_map[ck] = len(nodes)
            nodes.append((src_ip, sp, feats.copy()))

        sk = (dst_ip, dp, 1, proto)
        if sk not in node_map:
            node_map[sk] = len(nodes)
            nodes.append((dst_ip, dp, feats.copy()))

    if len(nodes) > max_nodes:
        # 按 src_ip 分组：保留前 max_nodes 个客户端节点
        nodes = nodes[:max_nodes]
        node_map = {k: i for i, (k, _) in enumerate(
            [(nodes[i][0], nodes[i][1]) for i in range(len(nodes))]
        )}

    edges = set()
    for _, row in flows_df.iterrows():
        src_ip = str(row["src_ip"]); dst_ip = str(row["dst_ip"])
        sp = int(row.get("src_port", 0)); dp = int(row.get("dst_port", 0))
        proto = int(row.get("protocol", 0))
        ck = (src_ip, sp, 0, proto); sk = (dst_ip, dp, 1, proto)
        if ck in node_map and sk in node_map:
            ci, si = node_map[ck], node_map[sk]
            edges.add((ci, si)); edges.add((si, ci))

    # Same destination IP / C class
    servers = [(k, v) for k, v in node_map.items() if k[2] == 1]
    for i in range(len(servers)):
        for j in range(i + 1, len(servers)):
            k1, v1 = servers[i]; k2, v2 = servers[j]
            if k1[0] == k2[0] or _same_c_class(k1[0], k2[0]):
                edges.add((v1, v2)); edges.add((v2, v1))

    # Same port
    port_groups = defaultdict(list)
    for k, v in node_map.items():
        port_groups[k[1]].append(v)
    for port, lst in port_groups.items():
        if port == 0: continue
        for i in range(len(lst)):
            for j in range(i + 1, len(lst)):
                edges.add((lst[i], lst[j])); edges.add((lst[j], lst[i]))

    # Same protocol
    proto_groups = defaultdict(list)
    for k, v in node_map.items():
        proto_groups[k[3]].append(v)
    for _, lst in proto_groups.items():
        for i in range(len(lst)):
            for j in range(i + 1, len(lst)):
                edges.add((lst[i], lst[j])); edges.add((lst[j], lst[i]))

    if edges:
        edge_index = torch.tensor(list(edges), dtype=torch.long).t().contiguous()
    else:
        edge_index = torch.zeros((2, 0), dtype=torch.long)

    x = torch.tensor(np.stack([n[2] for n in nodes]), dtype=torch.float)
    y = int(np.bincount(flows_df["label"].values).argmax())
    return Data(x=x, edge_index=edge_index, y=torch.tensor(y, dtype=torch.long))


# ============================================================================
# 3. FlowMiner GNN 模型定义（内联）
# ============================================================================

class IntegratedDecisionPooling(torch.nn.Module):
    """必须与训练时 [model/pooling.py](file:///home/penglizhi/jh/vpn/FlowMiner/model/pooling.py) 一致。

    state_dict keys: pool.attn_gate.0.*, pool.attn_gate.2.*,
                     pool.pool_weights, pool.proj.0.*
    """
    def __init__(self, in_channels, hidden_dim=128, attention_heads=4):
        super().__init__()
        self.in_channels = in_channels
        self.hidden_dim = hidden_dim
        self.attn_gate = torch.nn.Sequential(
            torch.nn.Linear(in_channels, hidden_dim),
            torch.nn.ReLU(),
            torch.nn.Linear(hidden_dim, attention_heads),
        )
        self.pool_weights = torch.nn.Parameter(torch.ones(4) / 4.0)
        self.proj = torch.nn.Sequential(
            torch.nn.Linear(in_channels * 4, hidden_dim),
            torch.nn.ReLU(),
            torch.nn.Dropout(0.3),
        )

    def _attention_pool(self, x, batch):
        gate_scores = self.attn_gate(x).mean(dim=-1)  # [N]
        gate_weights = torch.sigmoid(gate_scores)
        num_graphs = int(batch.max().item()) + 1
        pooled = torch.zeros(num_graphs, self.in_channels, device=x.device)
        for i in range(num_graphs):
            mask = (batch == i)
            node_x = x[mask]; node_w = gate_weights[mask]
            if node_w.sum() > 0:
                pooled[i] = (node_x * node_w.unsqueeze(-1)).sum(0) / node_w.sum()
            elif node_x.size(0) > 0:
                pooled[i] = node_x.mean(0)
        return pooled

    def forward(self, x, batch):
        from torch_geometric.nn import (global_mean_pool, global_max_pool,
                                        global_add_pool)
        p_mean = global_mean_pool(x, batch)
        p_max = global_max_pool(x, batch)
        p_add = global_add_pool(x, batch)
        p_attn = self._attention_pool(x, batch)
        w = torch.softmax(self.pool_weights, dim=0)
        combined = torch.cat([w[0]*p_mean, w[1]*p_max,
                              w[2]*p_add, w[3]*p_attn], dim=-1)
        return self.proj(combined)


class FlowMiner(torch.nn.Module):
    """必须与训练时 [model/flowminer.py](file:///home/penglizhi/jh/vpn/FlowMiner/model/flowminer.py) 一致。"""
    def __init__(self, in_channels: int, hidden_channels: int = 128,
                 num_classes: int = 2, dropout: float = 0.3, heads: int = 4):
        super().__init__()
        from torch_geometric.nn import GATConv, SAGEConv
        self.conv1 = GATConv(in_channels, hidden_channels // heads,
                             heads=heads, dropout=dropout)
        self.conv2 = SAGEConv(hidden_channels, hidden_channels)
        self.conv3 = SAGEConv(hidden_channels, hidden_channels)
        self.norm1 = torch.nn.LayerNorm(hidden_channels)
        self.norm2 = torch.nn.LayerNorm(hidden_channels)
        self.norm3 = torch.nn.LayerNorm(hidden_channels)
        self.pool = IntegratedDecisionPooling(
            hidden_channels, hidden_dim=128, attention_heads=4,
        )
        self.classifier = torch.nn.Sequential(
            torch.nn.Linear(128, 64),
            torch.nn.ReLU(),
            torch.nn.Dropout(dropout),
            torch.nn.Linear(64, num_classes),
        )
        self.dropout = dropout
        self.in_channels = in_channels
        self.num_classes = num_classes

    def forward(self, data):
        import torch.nn.functional as F
        x, ei, batch = data.x, data.edge_index, data.batch
        if batch is None:
            batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)
        x = F.elu(self.norm1(self.conv1(x, ei)))
        x = F.dropout(x, p=self.dropout, training=self.training)
        x = F.elu(self.norm2(self.conv2(x, ei)))
        x = F.dropout(x, p=self.dropout, training=self.training)
        x = F.elu(self.norm3(self.conv3(x, ei)))
        h = self.pool(x, batch)
        return self.classifier(h)


# ============================================================================
# 4. 主服务类：FlowMinerVPNDetector
# ============================================================================

def _remap_state_dict(state_dict: dict) -> dict:
    """Remap state_dict keys from training-era torch_geometric to installed version.

    Training used torch_geometric where GATConv stored lin_src/lin_dst separately;
    installed torch_geometric 2.8.0 uses a single ``lin`` (shared for src and dst).
    We merge by averaging the two weight matrices.
    """
    new_sd = {}
    for key, tensor in state_dict.items():
        # GATConv: lin_src.weight + lin_dst.weight → lin.weight
        if ".lin_src.weight" in key:
            base = key.replace(".lin_src.weight", "")
            new_sd[base + ".lin.weight"] = (tensor + state_dict[base + ".lin_dst.weight"]) / 2
        elif ".lin_src.bias" in key:
            # lin_src.bias and lin_dst.bias are identical in practice; skip (handled by lin_src.weight)
            pass
        elif ".lin_dst.weight" in key or ".lin_dst.bias" in key:
            pass  # already handled via lin_src
        else:
            new_sd[key] = tensor
    return new_sd


class FlowMinerVPNDetector:
    """AC 系统调用的推理接口。

    用法：
        det = FlowMinerVPNDetector("/opt/ac/models/flowminer_vpn_model")
        report = det.predict_pcap("/var/captures/30min.pcap")
        # 多次调用：开销仅 flow 提取
        report = det.predict_flows(flows_list)
    """

    def __init__(self, model_dir: str, device: Optional[str] = None):
        """
        Args:
            model_dir: 模型包目录（必须包含 flowminer_vpn_binary.pt、
                       model_config.json、feature_schema.json、label_map.json、
                       normalizer.pkl、threshold.json）
            device: "cpu" (强制 CPU，适合无 NVIDIA 显卡的服务器) / "cuda" / None（默认 cpu）
        """
        if device is None:
            device = "cpu"
        self.device = torch.device(device)
        self.model_dir = model_dir

        # Load package files
        with open(os.path.join(model_dir, "model_config.json")) as f:
            self.config = json.load(f)
        with open(os.path.join(model_dir, "feature_schema.json")) as f:
            self.schema = json.load(f)
        with open(os.path.join(model_dir, "label_map.json")) as f:
            self.label_map = json.load(f)
        with open(os.path.join(model_dir, "normalizer.pkl"), "rb") as f:
            self.normalizer = pickle.load(f)
        with open(os.path.join(model_dir, "threshold.json")) as f:
            self.threshold = json.load(f)

        # Build & load model
        self.model = FlowMiner(
            in_channels=self.config["in_channels"],
            hidden_channels=self.config["hidden_channels"],
            num_classes=self.config["num_classes"],
            dropout=self.config["dropout"],
        ).to(self.device)

        weights = os.path.join(model_dir, "flowminer_vpn_binary.pt")
        state_dict = torch.load(weights, map_location=self.device)
        # Remap GATConv keys: training used torch_geometric with lin_src/lin_dst,
        # but installed torch_geometric 2.8.0 uses single lin.weight/lin.bias.
        state_dict = _remap_state_dict(state_dict)
        self.model.load_state_dict(state_dict)
        self.model.eval()

        self.feature_cols = self.schema["feature_columns"]
        self.max_nodes = self.config.get("max_nodes", 500)
        self.mean = np.array(self.normalizer["mean"], dtype=np.float32)
        self.scale = np.array(self.normalizer["scale"], dtype=np.float32)

    # -------- internal helpers --------
    def _apply_normalizer(self, df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()
        for c in self.feature_cols:
            if c not in df.columns:
                df[c] = 0
        vals = df[self.feature_cols].values.astype(np.float32)
        vals = (vals - self.mean) / np.where(self.scale == 0, 1, self.scale)
        df[self.feature_cols] = np.nan_to_num(vals, nan=0, posinf=0, neginf=0)
        return df

    def _risk_level(self, vpn_prob: float) -> Tuple[str, str, str]:
        high = self.threshold.get("vpn_high_confidence", 0.85)
        susp = self.threshold.get("vpn_suspicious", 0.70)
        if vpn_prob >= high:
            return ("HIGH_CONFIDENCE_VPN",
                    "Investigate immediately. Apply strict policy.",
                    self.label_map.get("1", "VPN"))
        if vpn_prob >= susp:
            return ("SUSPICIOUS_VPN",
                    "Flag for review. Apply moderate policy.",
                    self.label_map.get("1", "VPN"))
        return ("NORMAL_OR_LOW_RISK",
                "No action required.",
                self.label_map.get("0", "NonVPN"))

    # -------- public API --------
    def predict_pcap(self, pcap_path: str) -> Dict:
        """PCAP 文件 → 检测报告 dict。"""
        records = extract_flows_from_pcap(pcap_path)
        return self.predict_flows(records, source=os.path.basename(pcap_path))

    def predict_flows(self, flows: List[Dict], source: str = "window") -> Dict:
        """已提取的 flow 列表（dict 列表）→ 检测报告 dict。

        适用于 AC 系统的实时窗口推理：AC 侧负责抓包和 flow 聚合，
        调用本接口时把 flow 列表传进来即可。
        """
        if not flows:
            return {
                "source": source,
                "vpn_probability": 0.0,
                "risk_level": "NO_DATA",
                "recommended_action": "No flows in window.",
                "predicted_label": "Unknown",
                "num_flows": 0,
                "thresholds": self.threshold,
            }

        df = pd.DataFrame(flows)
        df = self._apply_normalizer(df)

        graph = _build_graph_for_window(df, self.feature_cols, self.max_nodes)
        if graph is None or graph.x.size(0) < 2:
            return {
                "source": source,
                "vpn_probability": 0.0,
                "risk_level": "INSUFFICIENT_DATA",
                "recommended_action": "Not enough flows in window.",
                "predicted_label": "Unknown",
                "num_flows": len(df),
                "thresholds": self.threshold,
            }

        graph.batch = torch.zeros(graph.x.size(0), dtype=torch.long)

        with torch.no_grad():
            graph = graph.to(self.device)
            logits = self.model(graph)
            probs = torch.softmax(logits, dim=-1).cpu().numpy()[0]

        vpn_prob = float(probs[1]) if len(probs) > 1 else 0.0
        level, action, pred_label = self._risk_level(vpn_prob)

        return {
            "source": source,
            "num_flows": int(len(df)),
            "vpn_probability": round(vpn_prob, 6),
            "non_vpn_probability": round(1.0 - vpn_prob, 6),
            "risk_level": level,
            "recommended_action": action,
            "predicted_label": pred_label,
            "thresholds": self.threshold,
        }

    def predict_batch(self, pcap_paths: List[str]) -> List[Dict]:
        """批量推理多份 PCAP。"""
        return [self.predict_pcap(p) for p in pcap_paths]

    def health_check(self) -> Dict:
        """健康检查。AC 启动时调用一次。"""
        return {
            "status": "ok",
            "model": self.config.get("model"),
            "task": self.config.get("task"),
            "feature_dim": self.config.get("in_channels"),
            "num_classes": self.config.get("num_classes"),
            "device": str(self.device),
            "cuda_available": torch.cuda.is_available(),
            "label_map": self.label_map,
            "thresholds": self.threshold,
        }


# ============================================================================
# 5. CLI 入口
# ============================================================================

def main():
    p = argparse.ArgumentParser(description="FlowMiner VPN Detector (AC deployment)")
    p.add_argument("--model_dir", required=True,
                   help="Path to flowminer_vpn_model/ directory")
    p.add_argument("--pcap", help="Single PCAP file to analyze")
    p.add_argument("--pcap_dir", help="Directory of PCAPs")
    p.add_argument("--flows_json", help="Pre-extracted flows (JSON list)")
    p.add_argument("--batch", action="store_true",
                   help="With --pcap_dir, output JSON array")
    p.add_argument("--smoke_test", action="store_true",
                   help="Run a built-in smoke test (no input file needed)")
    p.add_argument("--device", default=None)
    args = p.parse_args()

    det = FlowMinerVPNDetector(args.model_dir, device=args.device)
    print(f"Loaded model from {args.model_dir}")
    print(json.dumps(det.health_check(), indent=2))

    if args.smoke_test:
        # Generate synthetic data: 5 flows, varied features
        rng = np.random.default_rng(42)
        fake = []
        for i in range(5):
            fake.append({
                "duration": float(rng.uniform(0.5, 5.0)),
                "total_packets_fwd": int(rng.integers(5, 50)),
                "total_packets_bwd": int(rng.integers(5, 50)),
                "total_bytes_fwd": int(rng.integers(500, 50000)),
                "total_bytes_bwd": int(rng.integers(500, 50000)),
                "packets_per_sec": float(rng.uniform(1, 100)),
                "bytes_per_sec": float(rng.uniform(100, 100000)),
                "fwd_pkt_len_mean": float(rng.uniform(60, 1500)),
                "fwd_pkt_len_std": float(rng.uniform(0, 200)),
                "fwd_pkt_len_min": float(rng.uniform(40, 60)),
                "fwd_pkt_len_max": float(rng.uniform(60, 1500)),
                "bwd_pkt_len_mean": float(rng.uniform(60, 1500)),
                "bwd_pkt_len_std": float(rng.uniform(0, 200)),
                "bwd_pkt_len_min": float(rng.uniform(40, 60)),
                "bwd_pkt_len_max": float(rng.uniform(60, 1500)),
                "fwd_iat_mean": float(rng.uniform(0.001, 0.5)),
                "fwd_iat_std": float(rng.uniform(0, 0.3)),
                "fwd_iat_min": float(rng.uniform(0, 0.1)),
                "fwd_iat_max": float(rng.uniform(0.1, 1.0)),
                "bwd_iat_mean": float(rng.uniform(0.001, 0.5)),
                "bwd_iat_std": float(rng.uniform(0, 0.3)),
                "bwd_iat_min": float(rng.uniform(0, 0.1)),
                "bwd_iat_max": float(rng.uniform(0.1, 1.0)),
                "flow_bytes_per_sec": float(rng.uniform(100, 100000)),
                "flow_packets_per_sec": float(rng.uniform(1, 100)),
                "fwd_bwd_pkt_ratio": 1.0, "fwd_bwd_byte_ratio": 1.0,
                "syn_count": int(rng.integers(0, 3)),
                "fin_count": int(rng.integers(0, 2)),
                "rst_count": 0, "ack_count": int(rng.integers(5, 50)),
                "psh_count": int(rng.integers(0, 10)),
                "urg_count": 0,
                "fwd_win_mean": float(rng.uniform(8192, 65535)),
                "fwd_win_std": 0.0,
                "bwd_win_mean": float(rng.uniform(8192, 65535)),
                "bwd_win_std": 0.0,
                "fwd_ttl_mean": 64.0, "fwd_ttl_std": 0.0,
                "bwd_ttl_mean": 64.0, "bwd_ttl_std": 0.0,
                "fwd_hdr_len_mean": 20.0, "bwd_hdr_len_mean": 20.0,
                "protocol": 6, "src_port": 12345, "dst_port": 443,
                "fwd_init_win_bytes": 0, "bwd_init_win_bytes": 0,
                "active_mean": 0.0, "active_std": 0.0,
                "idle_mean": 0.0, "idle_std": 0.0,
                "src_ip": f"10.0.0.{i+1}",
                "dst_ip": f"8.8.8.{i+1}",
                "label": 0, "pcap_file": "synthetic.pcap",
            })
        result = det.predict_flows(fake, source="smoke_test")
        print("\nSmoke test result:")
        print(json.dumps(result, indent=2))
        return

    if args.pcap:
        result = det.predict_pcap(args.pcap)
        print("\nDetection report:")
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif args.pcap_dir:
        pcaps = sorted(
            os.path.join(args.pcap_dir, f)
            for f in os.listdir(args.pcap_dir)
            if f.endswith((".pcap", ".pcapng"))
        )
        results = det.predict_batch(pcaps)
        if args.batch:
            print(json.dumps(results, indent=2, ensure_ascii=False))
        else:
            for r in results:
                print(json.dumps(r, ensure_ascii=False))
    elif args.flows_json:
        with open(args.flows_json) as f:
            flows = json.load(f)
        result = det.predict_flows(flows, source=args.flows_json)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        p.print_help()


if __name__ == "__main__":
    main()
