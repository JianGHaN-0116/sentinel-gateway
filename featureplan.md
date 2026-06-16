下面是**更改后的详细方案计划**。核心思想是：**不再把 OpenAppFilter 特征库当作唯一识别来源，而是把它作为“兼容导入的规则来源之一”，在你的系统内部重构成多证据融合识别引擎**。

OpenAppFilter 官方项目本身由三类组件构成：`kmod-oaf` 负责应用识别和客户端检测，`appfilter` 负责客户端管理和应用记录统计，`luci-app-oaf` 负责 LuCI Web 配置界面；其 README 也说明其核心特性包括 DPI 协议识别、L7 协议解析、HTTPS 域名解析、基于流的识别架构和自定义协议特征。这个结构说明它在 OpenWrt 上的准确率并不是单靠特征库，而是依赖“内核模块 + 服务进程 + Web 配置 + OpenWrt 网络上下文”的组合。([openappfilter.com][1]) ([GitHub][2])

# 基于零信任与 DLP 的智能上网行为安全管理系统更改方案计划

## 1. 更改目标

原方案中的应用识别模块需要从：

```text
应用特征库导入 → 单条规则匹配 → 输出应用类别 → 策略阻断
```

改成：

```text
OpenAppFilter 兼容特征库导入
        ↓
规则解析、清洗、标准化、编译
        ↓
DNS / SNI / QUIC / HTTP / 证书 / IP / 端口 / L7 / 行为多证据融合
        ↓
输出 app_id + app_category + confidence + evidence_chain
        ↓
策略引擎基于 app_id + confidence + 零信任风险评分执行动作
        ↓
全部识别结果、证据、策略命中、误判反馈、校准规则落库
```

最终目标不是复刻 OpenAppFilter，而是做一个**兼容 OpenAppFilter 特征格式、但在 x86/Linux 10Gbps 场景下重新实现的企业级上网行为安全治理系统**。

---

## 2. 更改后的总体架构

```text
+-------------------------------------------------------------+
| Web 管理面                                                   |
| - 首次部署向导                                               |
| - 网卡配置                                                   |
| - API Key 配置                                               |
| - 应用规则管理                                               |
| - DLP 策略管理                                               |
| - AI 助手                                                    |
| - 误判反馈与本地校准                                         |
+--------------------------+----------------------------------+
                           |
                           v
+-------------------------------------------------------------+
| 控制面                                                       |
| - OAF 兼容特征库导入器                                       |
| - 特征库版本管理                                             |
| - 规则标准化与编译                                           |
| - 策略编译器                                                 |
| - 零信任风险评分                                             |
| - AI 辅助分析                                                |
+--------------------------+----------------------------------+
                           |
                           v
+-------------------------------------------------------------+
| 高性能数据面                                                 |
| - AF_XDP / DPDK / eBPF                                       |
| - Flow Cache                                                 |
| - DNS 关联缓存                                               |
| - TLS / QUIC / HTTP 元数据解析                               |
| - 应用识别快速匹配                                           |
| - 策略执行：放行 / 阻断 / 限速 / 告警                         |
+--------------------------+----------------------------------+
                           |
                           v
+-------------------------------------------------------------+
| 数据库层                                                     |
| - PostgreSQL：配置、规则、用户、设备、初始化状态              |
| - ClickHouse：流日志、DNS、TLS、应用识别、策略命中、DLP 事件   |
| - Redis：运行时缓存，不作为最终存储                           |
+-------------------------------------------------------------+
```

这个架构仍然满足 A-ST 赛道对可运行软件系统、网络系统、源码、设计文档、演示成果的要求；挑战赛阶段还会考察创意、技术、应用、设计和效果。

---

# 3. OpenAppFilter 相关部分如何接入

## 3.1 不建议直接照搬 OpenAppFilter 代码

OpenAppFilter 官方仓库采用 GPL-2.0 许可证；README 中也明确提到，基于该项目进行衍生开发需要遵守 GPL-2.0，并保留项目仓库或网站信息，公司使用还需联系作者授权。([GitHub][2])

因此建议采用两层策略：

| 方式                           | 是否建议 | 原因                              |
| ---------------------------- | ---: | ------------------------------- |
| 直接复制 OpenAppFilter 内核模块和服务代码 |  不建议 | 许可证、平台依赖、10Gbps x86 改造成本高       |
| 直接运行 OpenAppFilter 插件作为核心引擎  |  不建议 | 依赖 OpenWrt，难以满足 10Gbps 和完整数据库落库 |
| 兼容其特征库格式，重新实现识别引擎            |   推荐 | 可控、可扩展、适合 x86/Linux 高性能网关       |
| 把 OpenAppFilter 作为规则参考和验证基线  |   推荐 | 可对比准确率，体现工程创新                   |

本项目中的模块建议命名为：

```text
OAF-Compatible Signature Adapter
```

中文名：

```text
应用特征库兼容导入器
```

它的作用是导入、解析、标准化、编译 OpenAppFilter 风格的应用特征，而不是直接把 OpenAppFilter 当作系统内核。

---

## 3.2 官方特征库格式兼容

OpenAppFilter 官方特征库教程说明，其特征描述文件为 `feature/feature.cfg`，格式大致为：

```text
$id $name:[$proto;$sport;$dport;$host url;$request;$dict]
```

其中包含应用 ID、应用名、协议、源端口、目的端口、Host/URL、HTTP 请求内容和 L7 字典特征；官方也说明 HTTPS 使用 SNI，L7 字典可用十六进制格式表达。([openappfilter.com][3])

你系统里要设计一个兼容解析器，把这类规则转为内部统一 IR。

### 原始规则示例

```text
3102 Tiktok:[tcp;;;tiktok;;]
5001 QUIC:[udp;;443;;;]
2001 Game:[udp;;10000;;;00:1a|02:2b|03:3c|04:4d]
```

### 转换后的内部规则

```json
{
  "source": "oaf_compatible",
  "raw_id": "3102",
  "app_id": "oaf_3102",
  "app_name": "Tiktok",
  "category": "video",
  "matchers": [
    {
      "type": "domain_or_sni",
      "protocol": "tcp",
      "value": "tiktok",
      "weight": 35
    }
  ],
  "risk_level": "medium",
  "confidence_base": 60,
  "feature_version": "2026-xx-xx"
}
```

---

# 4. 需要新增的核心模块

## 4.1 OAF 兼容特征库导入模块

### 模块目标

把 OpenAppFilter 风格的 `feature.tar.gz` 导入系统，解析 `feature.cfg`，读取应用图标、分类、应用 ID、协议特征，并全部落库。

### 处理流程

```text
上传 feature-xxx.tar.gz
        ↓
校验压缩包结构
        ↓
解压 feature.cfg 和 app_icons
        ↓
解析 #class 分类
        ↓
解析每一条应用规则
        ↓
校验字段合法性
        ↓
生成 raw_signature 记录
        ↓
转换为 internal_signature
        ↓
编译为运行时匹配结构
        ↓
写入 PostgreSQL
        ↓
通知数据面热更新
```

### 必须支持的字段

| 字段       | 说明                 |
| -------- | ------------------ |
| id       | 原始应用 ID            |
| name     | 应用名称               |
| class    | 应用分类               |
| proto    | tcp / udp          |
| sport    | 源端口                |
| dport    | 目的端口               |
| host_url | 域名、Host、SNI、URL 片段 |
| request  | HTTP URI 或请求内容     |
| dict     | L7 payload 十六进制字典  |
| icon     | 应用图标               |
| version  | 特征库版本              |
| source   | 规则来源               |

### PostgreSQL 表设计

```sql
CREATE TABLE oaf_feature_packages (
    id BIGSERIAL PRIMARY KEY,
    package_name VARCHAR(256) NOT NULL,
    package_hash VARCHAR(128) NOT NULL,
    version VARCHAR(64),
    uploaded_by VARCHAR(128),
    uploaded_at TIMESTAMP DEFAULT now(),
    status VARCHAR(32), -- uploaded / parsed / compiled / active / failed
    parse_error TEXT
);

CREATE TABLE oaf_raw_signatures (
    id BIGSERIAL PRIMARY KEY,
    package_id BIGINT NOT NULL,
    raw_app_id VARCHAR(64),
    raw_app_name VARCHAR(256),
    raw_class_id VARCHAR(64),
    raw_class_name VARCHAR(128),
    proto VARCHAR(16),
    sport VARCHAR(64),
    dport VARCHAR(64),
    host_url TEXT,
    request_pattern TEXT,
    dict_pattern TEXT,
    raw_line TEXT,
    parse_status VARCHAR(32),
    created_at TIMESTAMP DEFAULT now()
);

CREATE TABLE app_signatures_normalized (
    id BIGSERIAL PRIMARY KEY,
    source VARCHAR(64), -- oaf_compatible / manual / ai_suggested / feedback
    source_rule_id BIGINT,
    app_id VARCHAR(128),
    app_name VARCHAR(256),
    app_category VARCHAR(128),
    matcher_type VARCHAR(64), -- domain / sni / http_host / url / port / l7_dict / quic / ip
    matcher_value TEXT,
    protocol VARCHAR(16),
    src_port_min INT,
    src_port_max INT,
    dst_port_min INT,
    dst_port_max INT,
    weight INT DEFAULT 10,
    confidence_base INT DEFAULT 50,
    enabled BOOLEAN DEFAULT TRUE,
    feature_version VARCHAR(64),
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

---

## 4.2 规则编译模块

原始规则不能直接用于 10Gbps 主路径，必须编译。

### 编译目标

| 规则类型           | 编译结构                       |
| -------------- | -------------------------- |
| 域名 / SNI       | 反向后缀 Trie                  |
| URL / Host 关键词 | Aho-Corasick 自动机           |
| IP 段           | Radix Tree                 |
| 端口             | Interval Set               |
| L7 字典          | Offset-based Pattern Table |
| QUIC UDP/443   | Fast Path Rule             |
| 应用分类           | HashMap                    |
| 策略规则           | Priority Decision Tree     |

### 编译产物

```text
compiled_rules/
  app_domain.trie
  app_sni.trie
  app_url.ac
  app_ip.radix
  app_port.interval
  app_l7.pattern
  app_category.map
  policy_decision.tree
  version.json
```

### 编译流程

```text
读取 app_signatures_normalized
        ↓
过滤 disabled 规则
        ↓
规则冲突检测
        ↓
弱规则降权
        ↓
生成匹配结构
        ↓
写入 compiled_rule_versions
        ↓
数据面加载新版本
        ↓
老版本延迟释放
```

### 编译版本表

```sql
CREATE TABLE compiled_rule_versions (
    id BIGSERIAL PRIMARY KEY,
    version VARCHAR(64) NOT NULL,
    feature_package_id BIGINT,
    signature_count INT,
    domain_rule_count INT,
    sni_rule_count INT,
    url_rule_count INT,
    l7_rule_count INT,
    ip_rule_count INT,
    port_rule_count INT,
    compiled_path TEXT,
    checksum VARCHAR(128),
    status VARCHAR(32), -- compiling / active / failed / rollback
    created_at TIMESTAMP DEFAULT now(),
    activated_at TIMESTAMP
);
```

---

# 5. 识别准确率改进方案

## 5.1 不再“命中特征即判定”

必须改成：

```text
多个证据共同投票
        ↓
计算应用置信度
        ↓
生成证据链
        ↓
按置信度决定是否阻断
```

### 置信度公式

```text
AppScore(app) =
  DNSScore
+ SNIScore
+ HTTPHostScore
+ URLScore
+ CertScore
+ JA3JA4Score
+ IPScore
+ PortScore
+ L7Score
+ BehaviorScore
+ LocalRuleBoost
- ConflictPenalty
```

### 推荐权重

| 证据             |      权重 | 说明            |
| -------------- | ------: | ------------- |
| HTTP Host 精确命中 |      45 | 明文 HTTP 强证据   |
| URL 路径命中       |      45 | 明文 URL 强证据    |
| TLS SNI 精确命中   |      40 | HTTPS 强证据     |
| DNS 域名关联命中     |      35 | 强证据，但需 TTL 校验 |
| 管理员本地确认规则      |      50 | 最高优先级         |
| L7 字典命中        |      30 | 私有协议有效        |
| 证书 SAN / CN 命中 |      20 | 辅助证据          |
| JA3 / JA4 命中   |      15 | 客户端指纹辅助       |
| IP 前缀命中        |      10 | CDN 场景下弱证据    |
| 端口命中           |       5 | 只能粗分类         |
| 行为模型命中         |   10-20 | 视频、网盘、下载类有效   |
| 冲突惩罚           | -20~-50 | 多应用共享 CDN 时降权 |

---

## 5.2 识别结果分级

|   置信度 | 结果    | 策略动作        |
| ----: | ----- | ----------- |
|   ≥90 | 高可信识别 | 可阻断、限速、审计   |
| 75-89 | 可信识别  | 可限速、告警，谨慎阻断 |
| 60-74 | 弱识别   | 只审计，不建议阻断   |
| 40-59 | 疑似应用  | 进入待确认队列     |
|   <40 | 未知应用  | 仅记录         |

### 策略规则必须增加置信度条件

```sql
ALTER TABLE policy_rules
ADD COLUMN min_app_confidence INT DEFAULT 80;
```

策略示例：

```text
规则：禁止短视频
条件：
  app_category = video_short
  confidence >= 85
动作：
  block
```

这样可以避免特征库误判导致误封。

---

# 6. DNS 关联增强方案

OpenAppFilter 官方声称支持 HTTPS 域名解析并可独立于 DNS 工作，但在你的自研系统中，为了提高准确率，DNS 仍然必须作为核心证据之一。官方特征库也明确把 Host/URL/SNI 作为重要字段。([GitHub][2]) ([openappfilter.com][3])

## 6.1 DNS 关联缓存

```text
终端 IP/MAC
    ↓
DNS Query
    ↓
Domain → Resolved IP
    ↓
TTL 有效期
    ↓
后续 Flow 关联应用候选
```

### 数据库表

```sql
CREATE TABLE dns_resolution_events (
    timestamp DateTime NOT NULL,
    src_ip VARCHAR(64) NOT NULL,
    src_mac VARCHAR(64),
    user_id VARCHAR(128),
    query_domain TEXT NOT NULL,
    qtype VARCHAR(16),
    resolved_ip VARCHAR(64),
    ttl INT,
    expire_at TIMESTAMP,
    dns_server VARCHAR(64),
    app_candidate VARCHAR(128),
    confidence INT,
    created_at TIMESTAMP DEFAULT now()
);
```

### 运行时缓存 Key

```text
src_ip + resolved_ip → domain list
src_mac + resolved_ip → domain list
domain → app candidates
```

## 6.2 DNS 关联决策

```text
新建 TCP/UDP Flow
        ↓
查 src_ip + dst_ip 是否存在 DNS 解析记录
        ↓
如果存在且 TTL 未过期：
    domain_score = 35
    evidence += dns_resolution
否则：
    domain_score = 0
```

## 6.3 DoH / DoT 场景处理

如果终端使用 DoH/DoT，普通 DNS 关联会失效。需要补充：

| 场景        | 处理                   |
| --------- | -------------------- |
| DoH 可识别   | 标记为 encrypted_dns    |
| DoT 853   | 标记为 encrypted_dns    |
| 已知 DoH 域名 | 加入应用识别和策略            |
| DNS 不可见   | 依赖 SNI、证书、JA3/JA4、行为 |
| 严格网络      | 可要求强制使用本地 DNS        |

---

# 7. TLS / HTTPS / QUIC 解析增强方案

OpenAppFilter 官方特征库教程指出 HTTPS 使用 SNI；官方说明中也特别提示部分应用使用 QUIC，QUIC 加密后可能难以区分不同应用，测试时可考虑过滤 UDP 443。([openappfilter.com][3])

你的系统不能简单粗暴地把 UDP/443 都封掉，而是要分三层处理。

## 7.1 TLS 解析字段

必须解析并落库：

```text
SNI
ALPN
TLS Version
Cipher Suites
Extensions
JA3
JA4
Certificate Subject
Certificate Issuer
Certificate SAN
```

### ClickHouse 表

```sql
CREATE TABLE tls_metadata_logs
(
    timestamp DateTime64(3),
    flow_id String,
    src_ip String,
    src_mac String,
    user_id String,
    dst_ip String,
    dst_port UInt16,
    sni String,
    alpn String,
    tls_version String,
    ja3 String,
    ja4 String,
    cert_subject String,
    cert_issuer String,
    cert_san String,
    app_id String,
    app_category String,
    confidence UInt8,
    evidence Array(String),
    rule_version String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, sni);
```

## 7.2 QUIC 处理

### QUIC 识别字段

```text
UDP/443
QUIC Version
Initial Packet
TLS ClientHello
SNI
ALPN
Connection ID
Packet Size Pattern
Session Duration
```

### QUIC 策略分级

| 识别情况             | 动作                      |
| ---------------- | ----------------------- |
| QUIC 中可解析 SNI    | 按 SNI 识别应用              |
| QUIC 只知道 UDP/443 | 标记为 quic_unknown        |
| 用户策略要求严格识别       | 可降级阻断 QUIC，迫使回退 TCP/TLS |
| 不要求严格识别          | 仅审计或按风险限速               |
| DLP 高风险用户        | 可临时阻断 QUIC              |

### 策略示例

```text
规则名称：高风险用户禁用 QUIC
条件：
  risk_score >= 75
  protocol = udp
  dst_port = 443
动作：
  block
目的：
  迫使应用回退 TCP/TLS，提高 SNI 与应用识别能力
```

---

# 8. L7 字典规则增强方案

OpenAppFilter 特征库支持 L7 字典，格式类似：

```text
00:1a|02:2b|03:3c|04:4d
```

含义可以理解为：

```text
payload[0] = 0x1a
payload[2] = 0x2b
payload[3] = 0x3c
payload[4] = 0x4d
```

## 8.1 内部表示

```json
{
  "matcher_type": "l7_dict",
  "protocol": "udp",
  "dst_port": 10000,
  "patterns": [
    { "offset": 0, "value": "1a" },
    { "offset": 2, "value": "2b" },
    { "offset": 3, "value": "3c" },
    { "offset": 4, "value": "4d" }
  ],
  "weight": 30
}
```

## 8.2 高性能匹配限制

为了达到 10Gbps，L7 匹配不能无限制扫描全 payload。

建议限制：

```text
只检查首包 / 前 N 个包
只检查前 256B / 512B / 1024B
只对候选协议执行 L7 字典匹配
只对 UDP 私有协议、游戏、代理类应用启用
HTTP/TLS 不做深度 payload 扫描
```

## 8.3 数据库表

```sql
CREATE TABLE l7_dict_patterns (
    id BIGSERIAL PRIMARY KEY,
    signature_id BIGINT NOT NULL,
    protocol VARCHAR(16),
    dst_port_min INT,
    dst_port_max INT,
    offset_pos INT,
    byte_value VARCHAR(8),
    pattern_group VARCHAR(128),
    created_at TIMESTAMP DEFAULT now()
);
```

---

# 9. 本地校准与误判修正方案

这是解决“OpenAppFilter 特征库在你的系统里不准”的关键模块。

## 9.1 新增“误判反馈”入口

在每一条应用识别日志旁边提供按钮：

```text
识别错误
    ↓
选择正确应用 / 正确分类
    ↓
填写原因，可选
    ↓
提交反馈
```

### 反馈表

```sql
CREATE TABLE app_misclassification_feedback (
    id BIGSERIAL PRIMARY KEY,
    event_time TIMESTAMP NOT NULL,
    flow_id VARCHAR(128),
    original_app_id VARCHAR(128),
    original_app_name VARCHAR(256),
    original_category VARCHAR(128),
    original_confidence INT,
    corrected_app_id VARCHAR(128),
    corrected_app_name VARCHAR(256),
    corrected_category VARCHAR(128),
    feedback_user VARCHAR(128),
    feedback_reason TEXT,
    status VARCHAR(32), -- pending / accepted / rejected / converted_to_rule
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

## 9.2 本地规则生成流程

```text
误判反馈
    ↓
系统提取该 Flow 的 DNS / SNI / Host / Cert / JA3 / IP / Port / 行为
    ↓
AI 或规则引擎生成候选本地规则
    ↓
管理员确认
    ↓
进入灰度测试
    ↓
统计命中率和误判率
    ↓
转为正式规则
```

## 9.3 本地规则表

```sql
CREATE TABLE local_app_rules (
    id BIGSERIAL PRIMARY KEY,
    rule_name VARCHAR(256),
    app_id VARCHAR(128),
    app_name VARCHAR(256),
    category VARCHAR(128),
    matcher_type VARCHAR(64),
    matcher_value TEXT,
    protocol VARCHAR(16),
    dst_port VARCHAR(64),
    confidence_boost INT DEFAULT 30,
    source VARCHAR(64), -- manual / ai_suggested / feedback / imported
    status VARCHAR(32), -- draft / testing / active / disabled
    hit_count BIGINT DEFAULT 0,
    false_positive_count BIGINT DEFAULT 0,
    precision_estimate NUMERIC(5,2),
    created_by VARCHAR(128),
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

## 9.4 本地规则优先级

```text
管理员手工规则
  >
本地校准规则
  >
企业白名单 / 黑名单
  >
DNS/SNI 强证据
  >
OpenAppFilter 兼容特征库规则
  >
IP/端口弱证据
```

---

# 10. AI 在更改方案中的位置

AI 不进入 10Gbps 主路径，只进入控制面和离线分析面。

## 10.1 AI 做什么

| 功能       | 作用                       |
| -------- | ------------------------ |
| 未知应用聚类   | 对未知域名、SNI、证书、流量行为聚类      |
| 误判解释     | 说明为什么某条规则可能误判            |
| 候选规则生成   | 根据反馈生成本地规则草案             |
| 策略自然语言生成 | 管理员用自然语言生成策略             |
| 风险事件解释   | 对 DLP、异常访问、代理/VPN 行为生成解释 |
| 审计报告生成   | 生成日报、周报、整改建议             |

## 10.2 AI 生成本地规则示例

输入：

```json
{
  "wrong_app": "video_unknown",
  "correct_app": "某办公会议软件",
  "evidence": {
    "sni": "meeting.example.com",
    "dns": "meeting-cdn.example.com",
    "ja3": "xxx",
    "dst_port": 443,
    "behavior": "long_session_low_upload"
  }
}
```

AI 输出草案：

```json
{
  "rule_name": "local_meeting_app_sni_rule",
  "matcher_type": "sni_suffix",
  "matcher_value": "*.meeting.example.com",
  "app_name": "某办公会议软件",
  "category": "office_collaboration",
  "confidence_boost": 40,
  "suggested_action": "testing"
}
```

必须管理员确认后才进入灰度测试。

---

# 11. 数据全量落库更改方案

你的要求是“所有数据都必须落入数据库”。在 10Gbps 条件下，需要明确分层，否则系统会被数据库写入拖死。

## 11.1 强制全量落库的数据

以下数据必须 100% 落库：

| 数据         | 数据库                     |
| ---------- | ----------------------- |
| 初始化配置      | PostgreSQL              |
| 网卡配置       | PostgreSQL              |
| API Key 密文 | PostgreSQL              |
| 特征库包信息     | PostgreSQL              |
| 原始特征规则     | PostgreSQL              |
| 标准化规则      | PostgreSQL              |
| 编译规则版本     | PostgreSQL              |
| 策略配置       | PostgreSQL              |
| 用户、设备、用户组  | PostgreSQL              |
| DNS 事件     | ClickHouse              |
| TLS 元数据    | ClickHouse              |
| QUIC 元数据   | ClickHouse              |
| HTTP 元数据   | ClickHouse              |
| Flow 日志    | ClickHouse              |
| 应用识别结果     | ClickHouse              |
| 识别证据链      | ClickHouse              |
| 策略命中日志     | ClickHouse              |
| DLP 命中事件   | ClickHouse              |
| AI 调用审计    | ClickHouse / PostgreSQL |
| 误判反馈       | PostgreSQL              |
| 本地校准规则     | PostgreSQL              |
| 性能指标       | ClickHouse              |

## 11.2 原始包数据处理

10Gbps 等于约 1.25GB/s，全天原始流量约 108TB。若要求原始包 payload 也全部入库，必须使用分布式存储和分区压缩策略。建议在设计文档里写成两种模式：

### 默认模式：全量元数据落库

```text
Flow / DNS / TLS / QUIC / HTTP / 应用识别 / 策略命中 / DLP 事件 100% 落库
Payload 不全量保存，只保存 DLP 证据片段和 hash
```

### 取证模式：原始包块落库

```text
按时间窗口保存 pcap block
每个 block 生成 hash
ClickHouse 保存索引
压缩块保存到数据库 Blob 表或对象化存储
```

如果比赛中评委问“所有数据是否落库”，建议回答：

> 系统产生的配置数据、识别数据、策略数据、日志数据、审计数据、风险数据全部落库；原始包内容属于高成本取证数据，系统提供可选取证模式，按压缩块和索引方式保存，默认不开启全流量 payload 长期保存。

## 11.3 应用识别结果表

```sql
CREATE TABLE app_identification_logs
(
    timestamp DateTime64(3),
    flow_id String,
    src_ip String,
    src_mac String,
    user_id String,
    device_id String,
    dst_ip String,
    dst_port UInt16,
    protocol String,

    app_id String,
    app_name String,
    app_category String,
    confidence UInt8,

    dns_domain String,
    sni String,
    http_host String,
    url_path String,
    ja3 String,
    ja4 String,
    cert_subject String,
    cert_issuer String,

    matched_rule_ids Array(String),
    matched_evidence Array(String),
    feature_version String,
    local_rule_version String,

    action String,
    policy_id UInt64,
    reason String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, app_id, confidence);
```

---

# 12. 10Gbps 性能更改方案

## 12.1 主路径禁止做的事情

10Gbps 主路径中禁止：

```text
禁止调用 AI
禁止同步写数据库
禁止复杂正则全流量扫描
禁止逐包 Python 处理
禁止每个包查 PostgreSQL
禁止每个包查 ClickHouse
禁止保存完整 payload 后再决策
```

## 12.2 主路径只做的事情

```text
收包
  ↓
解析 L2/L3/L4
  ↓
Flow Cache 查询
  ↓
DNS/SNI/Host 快速查表
  ↓
OAF 兼容规则编译结构匹配
  ↓
本地规则匹配
  ↓
置信度计算
  ↓
策略缓存查询
  ↓
执行 allow/block/rate_limit
  ↓
异步队列投递日志
```

## 12.3 推荐技术路线

### 比赛 MVP 版

```text
Linux Bridge
+ nftables/tc
+ eBPF
+ AF_PACKET / AF_XDP
+ ClickHouse 批量写入
```

### 高性能版

```text
DPDK
+ RSS 多队列
+ CPU 绑核
+ HugePages
+ Zero-copy
+ Lock-free Ring Buffer
+ ClickHouse Native Batch Insert
```

## 12.4 数据面线程模型

```text
RX Thread 0-N
  ↓
Parser Thread 0-N
  ↓
Classifier Thread 0-N
  ↓
Policy Thread 0-N
  ↓
TX Thread 0-N

Side Channel:
  Metadata Queue
      ↓
  Batch Writer
      ↓
  ClickHouse
```

## 12.5 写库策略

| 数据类型          | 写入策略   |
| ------------- | ------ |
| 高风险 DLP 事件    | 立即写入   |
| 阻断事件          | 立即写入   |
| 策略命中          | 小批量写入  |
| Flow 日志       | 大批量写入  |
| TLS / DNS 元数据 | 批量写入   |
| 性能指标          | 秒级聚合写入 |
| AI 分析结果       | 异步写入   |

---

# 13. 首次部署初始化更改

你的系统必须在部署成功后第一次访问时让使用者填写全部配置。更改后的初始化向导要增加 OpenAppFilter 兼容特征库相关步骤。

## 13.1 初始化步骤

```text
第 1 步：创建管理员
第 2 步：选择部署模式
第 3 步：选择 LAN / WAN / MGMT 网卡
第 4 步：配置数据库
第 5 步：配置应用特征库来源
第 6 步：上传或下载 OAF 兼容特征库
第 7 步：配置 AI API Key
第 8 步：选择 DLP 模板
第 9 步：选择默认策略
第 10 步：性能自检
第 11 步：完成初始化
```

## 13.2 新增“应用特征库来源”配置项

| 配置项            | 说明                          |
| -------------- | --------------------------- |
| 特征库来源          | 本地上传 / URL 下载 / 手动创建        |
| 特征库格式          | OAF-compatible / JSON / CSV |
| 是否启用自动更新       | 是 / 否                       |
| 更新周期           | 每日 / 每周 / 手动                |
| 更新 API Key     | 可选                          |
| 是否启用本地校准       | 默认开启                        |
| 是否启用低置信度待确认    | 默认开启                        |
| 是否允许 AI 生成候选规则 | 默认关闭，需管理员开启                 |
| 低置信度阈值         | 默认 60                       |
| 阻断置信度阈值        | 默认 85                       |

## 13.3 初始化配置表

```sql
CREATE TABLE setup_feature_config (
    id BIGSERIAL PRIMARY KEY,
    feature_source_type VARCHAR(64),
    feature_format VARCHAR(64),
    feature_url TEXT,
    auto_update BOOLEAN DEFAULT FALSE,
    update_interval VARCHAR(64),
    api_key_credential_id BIGINT,
    enable_local_calibration BOOLEAN DEFAULT TRUE,
    enable_ai_rule_suggestion BOOLEAN DEFAULT FALSE,
    low_confidence_threshold INT DEFAULT 60,
    block_confidence_threshold INT DEFAULT 85,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

---

# 14. Web 页面更改方案

## 14.1 新增页面

```text
/system/feature-library
/system/feature-library/import
/system/feature-library/versions
/system/feature-library/rules
/system/feature-library/compile
/application/identification-logs
/application/low-confidence
/application/misclassification
/application/local-rules
/application/rule-testing
```

## 14.2 “特征库管理”页面

功能：

```text
上传 feature.tar.gz
查看解析结果
查看分类数量
查看应用数量
查看规则数量
查看解析失败规则
查看规则冲突
编译规则
启用版本
回滚版本
```

## 14.3 “低置信度识别”页面

展示：

```text
时间
用户
设备
目标 IP
域名
SNI
候选应用
候选分类
置信度
命中证据
建议动作
```

操作：

```text
标记正确
标记错误
归类为新应用
加入白名单
加入黑名单
生成本地规则
忽略
```

## 14.4 “规则测试”页面

允许管理员输入：

```text
域名
SNI
URL
IP
端口
协议
Payload Hex
```

系统输出：

```text
命中哪些规则
候选 app_id
置信度
证据链
是否会被阻断
命中的策略
```

这是比赛演示中非常有价值的功能。

---

# 15. 测试与验收方案

## 15.1 准确率测试集构建

需要构造四类测试流量：

| 类型           | 示例          |
| ------------ | ----------- |
| 明文 HTTP      | Host、URL 可见 |
| 标准 HTTPS     | SNI 可见      |
| QUIC / HTTP3 | UDP/443     |
| 私有 UDP 协议    | 游戏、视频、代理类   |

每类测试都记录真实标签：

```text
真实应用
应用分类
访问域名
访问时间
终端 IP
是否 QUIC
是否走 CDN
```

## 15.2 对比实验

至少做三组：

| 组别         | 方法                   |
| ---------- | -------------------- |
| Baseline A | 只使用 OAF 兼容特征库直接匹配    |
| Baseline B | OAF 兼容特征库 + DNS/SNI  |
| Proposed   | 多证据融合 + 本地校准 + 置信度模型 |

## 15.3 指标

| 指标              |       目标 |
| --------------- | -------: |
| 主流应用分类准确率       |    ≥ 90% |
| DNS/SNI 可见流量识别率 |    ≥ 92% |
| QUIC 流量基础分类识别率  |    ≥ 75% |
| 低置信度误阻断率        |     < 1% |
| 本地校准后准确率提升      |    ≥ 15% |
| 识别证据可追溯率        |     100% |
| 策略命中落库率         |     100% |
| 高风险事件落库率        |     100% |
| 10Gbps 大包吞吐     | ≥ 10Gbps |
| 数据库批量写入延迟       |       秒级 |

---

# 16. 开发阶段安排

## 阶段 1：OpenAppFilter 兼容层开发，1 周

任务：

```text
研究 feature.cfg 格式
实现 tar.gz 上传和解压
实现 #class 分类解析
实现应用规则解析
实现端口范围解析
实现 L7 dict 解析
实现 PostgreSQL 落库
```

交付：

```text
OAF 兼容特征库导入器
特征库版本表
原始规则表
标准化规则表
解析错误报告
```

---

## 阶段 2：规则编译器开发，1-2 周

任务：

```text
域名 Trie 编译
SNI Trie 编译
URL Aho-Corasick 编译
IP Radix 编译
端口 Interval 编译
L7 Pattern 编译
规则冲突检测
规则版本热更新
```

交付：

```text
编译规则版本
数据面可加载规则包
规则测试页面
规则回滚功能
```

---

## 阶段 3：多证据识别引擎开发，2 周

任务：

```text
Flow Cache
DNS 关联缓存
TLS SNI 解析
HTTP Host 解析
QUIC Initial 解析
证书字段解析
JA3/JA4 计算
多证据评分
证据链生成
```

交付：

```text
app_id + confidence + evidence 输出
应用识别日志落库
低置信度队列
未知应用队列
```

---

## 阶段 4：策略引擎改造，1 周

任务：

```text
策略增加 min_app_confidence
策略增加 evidence condition
策略增加 risk_score condition
策略增加 DLP condition
低置信度默认不阻断
高置信度才执行阻断
```

交付：

```text
置信度感知策略引擎
策略命中日志
策略测试器
阻断演示
```

---

## 阶段 5：本地校准与 AI 辅助，1-2 周

任务：

```text
误判反馈页面
本地规则生成
规则灰度测试
AI 候选规则生成
AI 误判解释
AI 周报生成
```

交付：

```text
本地规则库
误判修正流程
AI 规则建议
准确率提升报告
```

---

## 阶段 6：10Gbps 性能优化，2-3 周

任务：

```text
AF_XDP / DPDK 数据面
多队列 RSS
CPU 绑核
无锁队列
批量日志写入
ClickHouse 写入优化
Flow Cache 优化
规则匹配性能优化
```

交付：

```text
10Gbps 压测报告
吞吐量曲线
CPU 使用率报告
数据库写入延迟报告
```

---

# 17. 最终修改后的系统亮点

修改后，项目亮点可以这样写：

1. **兼容 OpenAppFilter 风格应用特征库**：支持导入 `feature.cfg`，兼容协议、端口、Host/SNI、HTTP 请求、L7 字典等规则类型。

2. **不依赖单一特征库**：将特征库规则作为基础证据，融合 DNS、TLS SNI、QUIC、HTTP、证书、JA3/JA4、行为特征和本地校准规则。

3. **置信度驱动的应用过滤**：每次识别输出 app_id、应用分类、置信度和证据链，低置信度不直接阻断。

4. **本地校准闭环**：管理员可对误判进行反馈，系统自动生成本地候选规则，并通过灰度验证提升准确率。

5. **AI 辅助但不进入主路径**：AI 用于策略生成、误判解释、规则建议和报告生成，不影响 10Gbps 数据面性能。

6. **全量审计落库**：配置、规则、识别结果、证据链、策略命中、DLP 事件、AI 调用、误判反馈全部进入数据库。

7. **面向 10Gbps 的高性能架构**：通过规则预编译、Flow Cache、异步批量写库、AF_XDP/DPDK、多队列和 CPU 绑核实现高速处理。

---

# 18. 推荐最终表述

最终计划书里建议这样描述 OpenAppFilter 的关系：

> 系统设计了 OpenAppFilter-compatible 应用特征库适配层，可导入并解析 OpenAppFilter 风格的 `feature.cfg` 规则，包括协议、端口、Host/SNI、HTTP 请求和 L7 字典特征。但系统不直接依赖单一特征库完成应用识别，而是将其转化为内部标准化规则，并与 DNS 关联、TLS/QUIC 元数据、证书指纹、JA3/JA4、流量行为和本地校准规则进行多证据融合，最终输出带置信度和证据链的应用识别结果。

这版更适合作为正式更改方案：既结合了 OpenAppFilter 官方项目，又解释了为什么原始特征库单独使用准确率不足，同时把你的系统提升成一个可解释、可校准、可审计、能支撑 10Gbps 的智能上网行为安全管理平台。

[1]: https://www.openappfilter.com/en/install.html "Install Guide - OpenAppFilter"
[2]: https://github.com/destan19/OpenAppFilter "GitHub - destan19/OpenAppFilter: OAF(OpenAppFilter) is a parental control software based on OpenWrt. It supports popular applications across gaming, video streaming, instant messaging, such as TikTok, YouTube, Facebook. Currently, it supports hundreds of different applications. · GitHub"
[3]: https://www.openappfilter.com/en/download.html "App Feature Download - OpenAppFilter"
