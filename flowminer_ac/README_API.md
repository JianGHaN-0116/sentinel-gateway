# FlowMinerVPNDetector API 接口说明

> AC 系统接入 FlowMiner GNN 流量检测服务的接口文档

---

## 1. 部署包结构

迁移包（`flowminer_ac_deploy.tar.gz`）解压后目录结构：

```
flowminer_ac/
├── flowminer_vpn_model/          # 模型目录（只读）
│   ├── flowminer_vpn_binary.pt   # PyTorch 模型权重（≈680 KB）
│   ├── model_config.json         # 模型结构配置
│   ├── feature_schema.json       # 52 维特征字段定义
│   ├── label_map.json            # 标签映射 {0: NonVPN, 1: VPN}
│   ├── normalizer.pkl            # StandardScaler (mean, scale)
│   └── threshold.json            # 风险阈值 {0.70, 0.85}
│
├── flowminer_service.py          # 推理服务（自包含，单文件）
├── requirements.txt              # Python 依赖清单
├── README_API.md                 # 本文档
└── tests/
    └── smoke_test.sh             # 冒烟测试脚本
```

---

## 2. 环境要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Python | 3.7+ | 运行时 |
| torch | 1.13.1 | 模型推理 |
| torch-geometric | 2.3.1 | GNN 图卷积 |
| dpkt | 1.9.8 | PCAP 解析 |
| numpy | 1.18+ | 数值计算 |
| pandas | 1.0+ | DataFrame 处理 |

安装：
```bash
pip install -r requirements.txt
```

---

## 3. Python API

### 3.1 导入

```python
import sys
sys.path.insert(0, "/opt/ac/flowminer_ac")
from flowminer_service import FlowMinerVPNDetector
```

### 3.2 初始化（程序启动时调用一次）

```python
det = FlowMinerVPNDetector(
    model_dir="/opt/ac/flowminer_ac/flowminer_vpn_model",
    device="cuda",   # 或 "cpu"，None 表示自动
)
```

> **建议**：单例化 detector，全局复用，避免反复加载模型。

### 3.3 健康检查

```python
status = det.health_check()
# {
#   "status": "ok",
#   "model": "FlowMiner",
#   "task": "vpn_binary_classification",
#   "feature_dim": 52,
#   "num_classes": 2,
#   "device": "cuda:0",
#   "cuda_available": true,
#   "label_map": {"0": "NonVPN", "1": "VPN"},
#   "thresholds": {"vpn_suspicious": 0.70, "vpn_high_confidence": 0.85}
# }
```

### 3.4 输入方式 A：直接传 PCAP 文件

```python
report = det.predict_pcap("/var/captures/30min_window.pcap")
```

> 内部会调用 `dpkt` 解析 PCAP、提取 5-tuple flow、构建图、推理。  
> 适合：AC 系统定期归档 30 分钟 pcap 文件后批量分析。

### 3.5 输入方式 B：传已提取的 flow 列表（推荐用于实时窗口）

```python
flows = [
    {
        "duration": 12.34,
        "total_packets_fwd": 23,
        "total_packets_bwd": 19,
        "total_bytes_fwd": 12345,
        "total_bytes_bwd": 9876,
        "packets_per_sec": 3.4,
        "bytes_per_sec": 1800.5,
        "fwd_pkt_len_mean": 537.0, "fwd_pkt_len_std": 100.0,
        "fwd_pkt_len_min": 60, "fwd_pkt_len_max": 1500,
        "bwd_pkt_len_mean": 519.0, "bwd_pkt_len_std": 80.0,
        "bwd_pkt_len_min": 60, "bwd_pkt_len_max": 1500,
        "fwd_iat_mean": 0.05, "fwd_iat_std": 0.02,
        "fwd_iat_min": 0.001, "fwd_iat_max": 0.2,
        "bwd_iat_mean": 0.06, "bwd_iat_std": 0.02,
        "bwd_iat_min": 0.001, "bwd_iat_max": 0.3,
        "flow_bytes_per_sec": 1800.5,
        "flow_packets_per_sec": 3.4,
        "fwd_bwd_pkt_ratio": 1.21, "fwd_bwd_byte_ratio": 1.25,
        "syn_count": 1, "fin_count": 0, "rst_count": 0,
        "ack_count": 40, "psh_count": 5, "urg_count": 0,
        "fwd_win_mean": 65535, "fwd_win_std": 0,
        "bwd_win_mean": 65535, "bwd_win_std": 0,
        "fwd_ttl_mean": 64, "fwd_ttl_std": 0,
        "bwd_ttl_mean": 64, "bwd_ttl_std": 0,
        "fwd_hdr_len_mean": 20, "bwd_hdr_len_mean": 20,
        "protocol": 6, "src_port": 54321, "dst_port": 443,
        "fwd_init_win_bytes": 0, "bwd_init_win_bytes": 0,
        "active_mean": 0.0, "active_std": 0.0,
        "idle_mean": 0.0, "idle_std": 0.0,
        "src_ip": "10.0.0.1",
        "dst_ip": "8.8.8.8",
    },
    # ... more flows ...
]
report = det.predict_flows(flows, source="terminal-192.168.1.5-30min")
```

> 适用于：AC 系统侧自行维护实时 flow 表（如来自 nDPI / Zeek / 自研采集器），  
> 把 30 分钟窗口内的全部 flow 聚合成 dict 列表送入即可。

**完整 52 维特征字段**参见 [feature_schema.json](file:///home/penglizhi/jh/vpn/FlowMiner/checkpoints/flowminer_vpn_binary/feature_schema.json)。

### 3.6 批量推理

```python
results = det.predict_batch([
    "/var/captures/window1.pcap",
    "/var/captures/window2.pcap",
])
```

### 3.7 返回报告字段

```json
{
  "source": "30min_window.pcap",
  "num_flows": 449,
  "vpn_probability": 0.920682,
  "non_vpn_probability": 0.079318,
  "risk_level": "HIGH_CONFIDENCE_VPN",
  "recommended_action": "Investigate immediately. Apply strict policy.",
  "predicted_label": "VPN",
  "thresholds": {
    "vpn_suspicious": 0.70,
    "vpn_high_confidence": 0.85
  }
}
```

| 字段 | 类型 | 说明 |
|------|------|------|
| `source` | str | 输入标识（文件名/终端ID） |
| `num_flows` | int | 本窗口有效 flow 数 |
| `vpn_probability` | float | P(VPN)，范围 0~1 |
| `non_vpn_probability` | float | P(NonVPN) = 1 - P(VPN) |
| `risk_level` | str | 见风险等级表 |
| `recommended_action` | str | 建议动作描述 |
| `predicted_label` | str | "VPN" / "NonVPN" |
| `thresholds` | dict | 决策阈值（可调） |

---

## 4. 风险等级判定

| P(VPN) | risk_level | 含义 |
|--------|-----------|------|
| ≥ 0.85 | `HIGH_CONFIDENCE_VPN` | 高可信疑似 VPN |
| 0.70 ~ 0.85 | `SUSPICIOUS_VPN` | 中可信疑似 VPN |
| < 0.70 | `NORMAL_OR_LOW_RISK` | 正常或低风险 |

阈值可通过修改 `threshold.json` 后重启服务调整。

---

## 5. 命令行用法（用于 cron / 一次性检测）

```bash
# 1. 单个 PCAP
python flowminer_service.py \
  --model_dir ./flowminer_vpn_model \
  --pcap /var/captures/30min.pcap

# 2. 整个目录的 PCAP（每行一份 JSON 报告）
python flowminer_service.py \
  --model_dir ./flowminer_vpn_model \
  --pcap_dir /var/captures/

# 3. 批量模式（输出 JSON 数组）
python flowminer_service.py \
  --model_dir ./flowminer_vpn_model \
  --pcap_dir /var/captures/ --batch

# 4. 冒烟测试（无需输入文件，验证模型加载）
python flowminer_service.py \
  --model_dir ./flowminer_vpn_model \
  --smoke_test

# 5. 从预提取的 flow JSON 推理
python flowminer_service.py \
  --model_dir ./flowminer_vpn_model \
  --flows_json flows.json
```

---

## 6. AC 系统集成示例

### 6.1 实时窗口模式（每 30 分钟一次）

```python
import time
import json
from flowminer_service import FlowMinerVPNDetector

det = FlowMinerVPNDetector("/opt/ac/flowminer_ac/flowminer_vpn_model")

def on_window_ready(flows_in_window, terminal_id):
    """
    由 AC 系统的 flow 聚合器调用。
    flows_in_window: List[Dict], 30 分钟内该终端的全部 flow 特征
    """
    report = det.predict_flows(
        flows_in_window,
        source=f"terminal-{terminal_id}-30min"
    )
    # 上报到 AC 决策引擎 / SIEM
    send_to_ac_policy_engine(report)
    return report

# AC 主循环
while True:
    flows = ac_flow_aggregator.flush_window()  # 业务方实现
    for terminal_id, flows_list in flows.items():
        on_window_ready(flows_list, terminal_id)
    time.sleep(1800)
```

### 6.2 离线 PCAP 模式

```bash
# AC 调度器每天凌晨 02:00 跑一次
0 2 * * * /usr/bin/python3 /opt/ac/flowminer_ac/flowminer_service.py \
  --model_dir /opt/ac/flowminer_ac/flowminer_vpn_model \
  --pcap_dir /var/captures/daily/ \
  --batch \
  >> /var/log/flowminer_detect.log 2>&1
```

### 6.3 HTTP 服务（可选：用 Flask 包一层）

```python
from flask import Flask, request, jsonify
from flowminer_service import FlowMinerVPNDetector

app = Flask(__name__)
det = FlowMinerVPNDetector("/opt/ac/flowminer_ac/flowminer_vpn_model")

@app.route("/detect", methods=["POST"])
def detect():
    data = request.get_json()
    flows = data.get("flows", [])
    source = data.get("source", "api")
    report = det.predict_flows(flows, source=source)
    return jsonify(report)

@app.route("/health", methods=["GET"])
def health():
    return jsonify(det.health_check())

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
```

---

## 7. 错误处理

| 异常 | 触发条件 | 返回 |
|------|----------|------|
| `FileNotFoundError` | model_dir 不存在 | 抛出，由 AC 捕获 |
| 0 flow | PCAP 为空 / 全是非 TCP/UDP | `INSUFFICIENT_DATA`，P(VPN)=0 |
| < 2 node | flow 数 < 2，建图失败 | `INSUFFICIENT_DATA`，P(VPN)=0 |
| `dpkt.UnpackError` | 损坏 PCAP | Warning 跳过，建议换文件 |

服务**不会**因单个窗口失败而崩溃；返回 `INSUFFICIENT_DATA` 让 AC 自行决策。

---

## 8. 性能参考

- 模型加载：< 2 秒（CPU）/ < 0.5 秒（GPU）
- 单窗口推理：~50 ms / 1k flows（CPU）/ ~10 ms（GPU）
- 内存占用：模型 ~5 MB，工作集 ~50 MB

---

## 9. 后续扩展接口

- **更新阈值**：编辑 `threshold.json` 后重启服务即可生效
- **多分类**（5 类：Normal / VPN / Tor / Proxy / Unknown）：重新训练后产出新模型包，直接替换 `flowminer_vpn_model/` 目录
- **更多特征**（SNI / JA3）：扩展 `predict_flows` 入参 dict + 同步更新 `feature_schema.json` + 重训

---

## 10. 联系方式

服务异常时，请提供：
1. `flowminer_service.py --smoke_test` 的输出
2. `health_check()` 的返回
3. 出错 PCAP/flow 的前 5 条样本

