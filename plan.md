下面给你一版**开发计划书正文级别**的方案，题目仍然定为：

# 基于零信任与 DLP 的智能上网行为安全管理系统开发计划书

该方向可以对齐 A-ST 赛道的网络安全、数据安全、应用安全、安全监测、零信任、DLP、AI 安全治理等要求；A-ST 赛道也明确鼓励可运行的软件系统、网络系统或实物系统。 你给的应用识别特征库页面显示其支持应用分类过滤、自定义 URL、端口、L7 负载特征和 DPI 能力，可作为本系统的应用识别规则来源之一。([OpenAppFilter][1])

---

## 1. 项目定位

本项目不是传统“封网站、限速、审计”的普通上网行为管理系统，而是面向校园网、企业网、实验室网、办公网的**智能安全治理网关**。

系统以 10Gbps 线速处理为目标，融合：

1. 应用识别与访问控制；
2. 用户、设备、应用、时间、行为的零信任风险评估；
3. 敏感数据外发检测，即 DLP；
4. 加密流量元数据分析；
5. AI 辅助策略生成、事件解释和风险报告；
6. 全量配置、日志、事件、识别结果、审计结果落库；
7. 部署成功后首次访问自动进入初始化向导，由使用者填写内外网卡、管理口、数据库策略、API Key、特征库更新地址、管理员账号等配置。

---

## 2. 系统总目标

### 2.1 功能目标

系统应实现以下核心能力：

| 模块     | 目标                                                |
| ------ | ------------------------------------------------- |
| 部署初始化  | 首次访问自动进入配置向导，填写内外网卡、管理口、API Key、特征库、管理员账号等        |
| 应用识别   | 基于应用特征库、DNS、TLS SNI、HTTP Host、端口、L7 特征、流量行为进行应用分类 |
| 应用过滤   | 支持按应用、分类、用户组、时间段、风险等级进行放行、阻断、限速、告警                |
| 零信任访问  | 基于用户、设备、位置、时间、行为、历史风险动态计算访问风险                     |
| DLP 检测 | 识别敏感字段、敏感文件、账号密钥、隐私数据、外发行为                        |
| AI 分析  | 支持自然语言策略生成、风险事件解释、异常行为总结、审计报告生成                   |
| 数据落库   | 所有配置、规则、流量元数据、识别结果、策略命中、DLP 事件、AI 结果、系统指标都进入数据库   |
| 性能目标   | 数据面处理能力达到 10Gbps 线速级别                             |
| 可视化    | 提供态势大屏、风险排行、应用排行、用户行为画像、审计报表                      |

---

## 3. 关键约束与设计原则

### 3.1 10Gbps 性能约束

10Gbps 意味着理论数据量约为：

```text
10 Gbps = 1.25 GB/s
1 天原始流量 ≈ 108 TB/day
```

所以必须明确：
**系统默认全量落库的是流量元数据、会话记录、识别结果、策略命中、DLP 摘要、审计事件、配置和系统指标。**

如果要求“原始包内容也全量落库”，则需要独立部署超大规模存储集群，每天至少 100TB 以上容量，实际加索引、压缩、冗余后会更高。普通比赛环境或单机环境不建议全量保存原始 payload。

本计划采用如下落库原则：

| 数据类型        |        是否落库 | 存储方式                    |
| ----------- | ----------: | ----------------------- |
| 系统配置        |           是 | PostgreSQL              |
| 管理员配置       |           是 | PostgreSQL              |
| 网卡配置        |           是 | PostgreSQL              |
| API Key 密文  |           是 | PostgreSQL，加密字段         |
| 应用特征库       |           是 | PostgreSQL + 版本表        |
| 用户、设备、用户组   |           是 | PostgreSQL              |
| 策略配置        |           是 | PostgreSQL              |
| DNS 日志      |           是 | ClickHouse              |
| TLS 元数据     |           是 | ClickHouse              |
| HTTP 元数据    |           是 | ClickHouse              |
| 五元组流记录      |           是 | ClickHouse              |
| 应用识别结果      |           是 | ClickHouse              |
| 策略命中记录      |           是 | ClickHouse              |
| DLP 命中事件    |           是 | ClickHouse              |
| AI 分析结果     |           是 | ClickHouse / PostgreSQL |
| 系统性能指标      |           是 | ClickHouse              |
| 原始包 payload | 默认不全量保存，可配置 | 高成本模式下分片压缩入库或外部对象存储索引入库 |

### 3.2 AI 不进入 10Gbps 主路径

AI 模型不能放在数据面主路径中，否则无法保证 10Gbps。
AI 只用于：

1. 低频策略生成；
2. 风险事件解释；
3. 日志聚合摘要；
4. DLP 语义辅助判断；
5. 审计报告生成；
6. 异常行为离线分析。

实时阻断路径必须依赖：

```text
规则引擎 + 内存缓存 + 应用特征匹配 + 风险评分模型
```

### 3.3 HTTPS 处理边界

系统默认不做非法中间人解密。

对 HTTPS 的识别主要依赖：

1. DNS 域名；
2. TLS SNI；
3. TLS 证书信息；
4. JA3/JA4 指纹；
5. ALPN；
6. IP、端口、ASN；
7. 流量方向、包长序列、连接频率、会话时长；
8. 应用特征库中的域名、URL、端口和 L7 特征。

如果要做 HTTPS 内容级 DLP，需要部署：

1. 企业授权 HTTPS 代理；
2. 终端安装企业根证书；
3. 明确授权范围；
4. 管理员在首次配置中开启。

---

# 4. 系统总体架构

## 4.1 逻辑架构

```text
用户终端 / 内网设备
        |
        |  内网网卡 LAN
        v
+-------------------------------+
| 智能上网行为安全管理网关       |
|                               |
| 1. 高性能数据面               |
|    - DPDK / AF_XDP / eBPF     |
|    - 流表缓存                 |
|    - 应用识别                 |
|    - 策略判定                 |
|    - 限速 / 阻断 / 放行       |
|                               |
| 2. 安全分析面                 |
|    - DLP 检测                 |
|    - 零信任风险评分           |
|    - 用户行为画像             |
|    - 异常行为检测             |
|                               |
| 3. 控制管理面                 |
|    - Web 管理后台             |
|    - 首次部署向导             |
|    - 策略配置                 |
|    - 特征库管理               |
|    - API Key 管理             |
|                               |
| 4. AI 辅助面                  |
|    - 策略生成                 |
|    - 告警解释                 |
|    - 审计报告                 |
|    - 风险摘要                 |
+-------------------------------+
        |
        |  外网网卡 WAN
        v
互联网 / 上级网络
```

---

## 4.2 推荐部署模式

### 模式一：透明网桥模式，推荐

```text
内网交换机  ——  LAN 网卡  [系统网关]  WAN 网卡  ——  出口路由器
```

特点：

1. 对原网络改造小；
2. 不改变终端默认网关；
3. 适合比赛演示；
4. 可以做阻断、限速、审计；
5. 性能最容易优化到 10Gbps。

---

### 模式二：路由网关模式

```text
终端默认网关 = 本系统 LAN IP
本系统 WAN IP 连接上级路由器
```

特点：

1. 支持 NAT、DHCP、DNS 代理；
2. 管控能力强；
3. 需要改动网络结构。

---

### 模式三：旁路审计模式

```text
交换机镜像口 —— 系统采集网卡
```

特点：

1. 不影响业务；
2. 只能审计和告警；
3. 不能直接阻断；
4. 适合第一阶段开发和演示。

---

# 5. 首次访问初始化设计

## 5.1 初始化原则

系统部署完成后，第一次访问 Web 管理后台时，必须进入初始化向导。

初始化流程必须满足：

1. 未初始化前禁止进入正常管理页面；
2. 未初始化前只能访问 `/setup` 相关接口；
3. 初始化完成后写入数据库；
4. 初始化完成后锁定 setup 流程；
5. 后续修改配置必须通过管理员登录后进入系统设置；
6. 所有配置项必须落库；
7. API Key 必须加密存储；
8. 初始化过程需要生成完整审计记录。

---

## 5.2 首次访问流程

```text
浏览器访问管理地址
        |
        v
检测 system_init_state
        |
        +-- 未初始化 --> 进入 Setup Wizard
        |
        +-- 已初始化 --> 跳转登录页
```

---

## 5.3 初始化向导步骤

### 第 1 步：创建系统管理员

填写：

| 字段       | 说明     |
| -------- | ------ |
| 管理员用户名   | 必填     |
| 管理员密码    | 必填，强密码 |
| 管理员邮箱    | 可选     |
| 手机号      | 可选     |
| MFA 是否开启 | 可选     |
| 安全问题     | 可选     |

落库表：

```text
admin_users
admin_auth_methods
system_audit_log
```

---

### 第 2 步：选择部署模式

可选：

1. 透明网桥模式；
2. 路由网关模式；
3. 旁路审计模式。

落库字段：

```text
deployment_mode = bridge / router / mirror
```

---

### 第 3 步：配置网卡

系统自动扫描服务器网卡：

```text
eth0
eth1
ens3f0
ens3f1
eno1
...
```

使用者需要填写：

| 配置项       | 说明               |
| --------- | ---------------- |
| 内网网卡 LAN  | 连接内网交换机          |
| 外网网卡 WAN  | 连接出口路由器          |
| 管理网卡 MGMT | 可选，访问后台          |
| 是否启用旁路镜像口 | 可选               |
| 是否启用网桥    | bridge 模式必选      |
| 是否启用 NAT  | router 模式可选      |
| 是否启用 DHCP | router 模式可选      |
| MTU       | 默认 1500，可支持 9000 |
| 网卡速率检查    | 必须检测是否为 10GbE    |

需要做防误配置检查：

```text
LAN 网卡不能等于 WAN 网卡
MGMT 网卡建议不要与 LAN/WAN 混用
WAN 未连接时提示
LAN 未连接时提示
网卡速率低于 10GbE 时警告
```

落库表：

```text
network_interfaces
network_roles
network_runtime_state
system_audit_log
```

---

### 第 4 步：配置数据库策略

默认建议系统自带：

1. PostgreSQL：配置、用户、策略、特征库；
2. ClickHouse：高吞吐日志、流量元数据、事件。

初始化页面填写：

| 配置项            | 说明             |
| -------------- | -------------- |
| PostgreSQL 地址  | 默认本机           |
| PostgreSQL 端口  | 默认 5432        |
| PostgreSQL 用户名 | 必填             |
| PostgreSQL 密码  | 必填             |
| ClickHouse 地址  | 默认本机           |
| ClickHouse 端口  | 默认 8123 / 9000 |
| ClickHouse 用户名 | 必填             |
| ClickHouse 密码  | 必填             |
| 日志保留天数         | 默认 30 天        |
| 原始包保存策略        | 默认不保存 payload  |
| 高性能批量写入大小      | 默认 50,000 条    |
| 数据压缩           | 默认开启           |
| 分区策略           | 按天分区           |

落库表：

```text
database_config
retention_policy
storage_policy
```

---

### 第 5 步：配置应用识别特征库

不要在系统界面中暴露具体来源名称，只叫：

```text
应用识别特征库
```

填写：

| 配置项             | 说明                |
| --------------- | ----------------- |
| 特征库来源           | URL / 本地文件 / 手动上传 |
| 更新周期            | 每日 / 每周 / 手动      |
| 更新 API Key      | 如果需要              |
| 是否启用自动更新        | 默认开启              |
| 是否允许自定义规则       | 默认开启              |
| 是否启用 L7 特征匹配    | 默认开启              |
| 是否启用域名规则        | 默认开启              |
| 是否启用端口规则        | 默认开启              |
| 是否启用 URL 规则     | 默认开启              |
| 是否启用 TLS/SNI 规则 | 默认开启              |

落库表：

```text
app_feature_sources
app_feature_versions
app_signatures
app_categories
app_signature_compile_jobs
```

---

### 第 6 步：配置 AI API Key

可选配置：

| 配置项          | 说明            |
| ------------ | ------------- |
| AI 服务类型      | 云端 API / 本地模型 |
| API Base URL | 可选            |
| API Key      | 加密存储          |
| 默认模型         | 用于报告、解释、策略生成  |
| 是否允许发送日志摘要   | 默认关闭          |
| 是否允许发送敏感内容   | 默认关闭          |
| 脱敏后再调用 AI    | 默认开启          |
| 最大上下文长度      | 可配置           |

AI API Key 必须：

1. 前端不回显完整 Key；
2. 后端加密存储；
3. 日志中永不打印；
4. 调用前进行脱敏；
5. 管理员可轮换。

落库表：

```text
ai_provider_config
api_credentials
ai_prompt_templates
ai_call_audit_log
```

---

### 第 7 步：配置 DLP 策略

初始化时提供默认模板：

1. 个人隐私保护模板；
2. 企业数据防泄漏模板；
3. 高校办公网络模板；
4. 实验室代码与密钥保护模板；
5. 宽松审计模板；
6. 严格阻断模板。

默认检测内容：

| 类型    | 示例                     |
| ----- | ---------------------- |
| 身份证号  | 居民身份证                  |
| 手机号   | 11 位手机号                |
| 邮箱    | 企业邮箱、个人邮箱              |
| 银行卡   | 银行卡号                   |
| 密码字段  | password、passwd、pwd    |
| Token | API Token、Access Token |
| AK/SK | 云平台密钥                  |
| 私钥    | RSA、SSH、PEM            |
| 内部文档  | 关键字、文件名、文件类型           |
| 源代码   | Git diff、源码压缩包         |
| 数据库导出 | SQL、CSV、XLSX           |

落库表：

```text
dlp_rules
dlp_rule_groups
dlp_sensitive_patterns
dlp_policy_templates
```

---

### 第 8 步：配置默认访问策略

初始化时让用户选择默认策略：

| 策略模式  | 行为             |
| ----- | -------------- |
| 宽松模式  | 默认放行，只记录高风险    |
| 平衡模式  | 阻断明显违规，记录中低风险  |
| 严格模式  | 高风险应用和外发行为直接阻断 |
| 仅审计模式 | 不阻断，只记录和告警     |

落库表：

```text
policy_sets
policy_rules
policy_actions
```

---

# 6. 核心功能模块设计

## 6.1 高性能数据面模块

### 目标

实现 10Gbps 级别流量处理。

### 技术路线

推荐分两阶段实现。

第一阶段，比赛可运行版本：

```text
Linux Bridge + nftables/tc + eBPF + AF_PACKET/AF_XDP
```

第二阶段，高性能版本：

```text
DPDK / AF_XDP + 多队列 RSS + 零拷贝 + 批处理
```

### 数据面处理流程

```text
收包
  ↓
解析 L2/L3/L4
  ↓
生成五元组 flow_key
  ↓
查询内存流表
  ↓
新流进入应用识别
  ↓
匹配应用特征
  ↓
查询策略缓存
  ↓
执行动作：放行 / 阻断 / 限速 / 告警 / 旁路记录
  ↓
异步写入数据库
```

### 性能优化要点

1. 网卡开启多队列；
2. RSS 按五元组分流；
3. CPU 绑核；
4. 中断亲和性固定；
5. 使用 hugepages；
6. 批量收包；
7. 批量写库；
8. 热点策略常驻内存；
9. 应用规则编译成高效匹配结构；
10. 所有日志异步写入；
11. 主路径不调用 AI；
12. 主路径不做复杂数据库查询。

---

## 6.2 应用识别模块

### 识别依据

应用识别需要融合多种特征：

| 特征         | 说明                                |
| ---------- | --------------------------------- |
| 域名         | DNS Query、HTTP Host、TLS SNI       |
| URL        | HTTP URL、路径、参数模式                  |
| 端口         | 常见应用端口                            |
| IP 段       | 已知服务 IP 段                         |
| TLS 指纹     | JA3/JA4、证书、ALPN                   |
| L7 Payload | 明文协议特征                            |
| 流量行为       | 包长序列、连接频率、会话时长                    |
| QUIC 特征    | UDP/443、TLS ClientHello、SNI 可见时识别 |
| 自定义规则      | 管理员手工添加                           |

### 应用分类

建议内置分类：

```text
即时通讯
短视频
长视频
网络游戏
网盘
下载工具
远程控制
代理/VPN
开发工具
办公协作
邮件
金融支付
云服务
AI 应用
社交媒体
新闻资讯
学习教育
恶意/高风险应用
未知应用
```

### 特征库导入流程

```text
下载/上传应用特征库
        ↓
格式校验
        ↓
版本号生成
        ↓
规则标准化
        ↓
分类映射
        ↓
冲突检测
        ↓
编译为运行时匹配结构
        ↓
写入数据库
        ↓
通知数据面热更新
```

### 规则标准化格式

建议统一为：

```json
{
  "app_id": "cloud_drive_x",
  "app_name": "某网盘",
  "category": "cloud_drive",
  "risk_level": "medium",
  "matchers": [
    {
      "type": "domain",
      "value": "*.example.com"
    },
    {
      "type": "sni",
      "value": "*.examplecdn.com"
    },
    {
      "type": "port",
      "value": "443"
    },
    {
      "type": "l7_payload",
      "value": "specific_signature"
    }
  ],
  "version": "2026.01.01"
}
```

---

## 6.3 策略引擎模块

### 策略模型

策略应支持：

```text
用户 / 用户组
设备 / 设备组
源 IP / 源网段
目标域名 / 目标 IP
应用 / 应用分类
时间段
风险等级
DLP 命中状态
AI 风险标签
动作
```

### 策略动作

| 动作               | 说明      |
| ---------------- | ------- |
| allow            | 放行      |
| block            | 阻断      |
| rate_limit       | 限速      |
| alert            | 告警      |
| audit_only       | 仅审计     |
| redirect         | 重定向到提示页 |
| quarantine       | 隔离设备    |
| require_auth     | 要求重新认证  |
| require_approval | 需要管理员审批 |

### 策略优先级

建议顺序：

```text
紧急封禁策略
  >
DLP 严重泄露策略
  >
零信任高风险策略
  >
管理员自定义策略
  >
应用分类策略
  >
默认策略
```

### 策略示例

```text
规则 1：
用户组 = 学生
时间 = 上课时间
应用分类 = 游戏 / 短视频
动作 = 阻断

规则 2：
用户组 = 办公人员
应用分类 = 网盘
DLP 命中 = 身份证 / 手机号 / 合同
动作 = 阻断 + 告警 + 生成审计事件

规则 3：
设备状态 = 未知设备
目标 = 内部管理系统
动作 = 拒绝访问

规则 4：
用户风险分 > 80
动作 = 限速 + 告警 + 要求二次认证
```

---

## 6.4 零信任风险评分模块

### 风险评分维度

```text
RiskScore =
用户风险
+ 设备风险
+ 应用风险
+ 时间风险
+ 访问目标风险
+ 行为异常风险
+ DLP 风险
+ 历史违规风险
```

### 评分样例

| 指标             |  分值 |
| -------------- | --: |
| 未知设备           | +20 |
| 非工作时间访问        | +10 |
| 访问代理/VPN       | +25 |
| 访问恶意域名         | +40 |
| 大流量上传          | +20 |
| DLP 命中身份证      | +30 |
| DLP 命中 API Key | +50 |
| 历史 7 天多次违规     | +20 |

### 风险等级

|     分数 | 等级   | 动作建议       |
| -----: | ---- | ---------- |
|   0-30 | 低风险  | 放行并记录      |
|  31-60 | 中风险  | 告警或限速      |
|  61-80 | 高风险  | 阻断或二次认证    |
| 81-100 | 严重风险 | 阻断、隔离、生成报告 |

---

## 6.5 DLP 数据防泄漏模块

### 检测对象

1. HTTP 表单；
2. 文件上传；
3. 明文协议；
4. 显式 HTTPS 代理流量；
5. 邮件附件；
6. 网盘上传行为；
7. 大流量外发；
8. API 返回数据；
9. 剪贴板或终端代理数据，若后续做终端 Agent。

### DLP 检测方法

| 方法     | 用途                        |
| ------ | ------------------------- |
| 正则表达式  | 身份证、手机号、邮箱、银行卡            |
| 关键词匹配  | 内部项目名、保密词、合同关键词           |
| 文件类型识别 | docx、xlsx、pdf、zip、sql、csv |
| 文件指纹   | 敏感文件 hash                 |
| 密钥识别   | AK/SK、Token、私钥            |
| 语义分类   | AI 辅助判断文本是否敏感             |
| 行为检测   | 突然大量上传、非工作时间外发            |
| 目标检测   | 外部网盘、个人邮箱、匿名传输服务          |

### DLP 事件字段

```text
event_id
timestamp
user_id
device_id
src_ip
dst_ip
dst_domain
app_id
app_category
file_name
file_type
sensitive_type
sensitive_count
risk_level
action
evidence_hash
raw_excerpt_masked
policy_id
trace_id
```

注意：
DLP 证据必须脱敏保存。例如身份证只保存：

```text
3701**********1234
```

---

## 6.6 AI 辅助模块

AI 只做辅助决策，不进入高速转发主路径。

### AI 功能一：自然语言生成策略

管理员输入：

```text
禁止学生在上课时间访问游戏和短视频，但是允许访问学习平台。
```

系统生成：

```text
用户组 = 学生
时间段 = 周一至周五 08:00-17:30
应用分类 = 游戏, 短视频
动作 = 阻断
例外 = 学习教育类应用
```

生成后必须由管理员确认，不能自动生效。

---

### AI 功能二：风险事件解释

输入：

```text
用户 A 在 10 分钟内向外部网盘上传 1.8GB 数据，并命中 42 个手机号和 3 个疑似 Token。
```

AI 输出：

```text
该行为疑似数据外发。风险来源包括：
1. 上传目标为外部网盘；
2. 上传量明显高于该用户历史均值；
3. 文件内容命中敏感字段；
4. 行为发生在非正常办公时间。

建议动作：
1. 暂停该用户外发权限；
2. 通知管理员复核；
3. 保留审计证据；
4. 检查终端是否存在恶意程序。
```

---

### AI 功能三：日报、周报、审计报告

自动生成：

1. 今日高风险用户；
2. 今日高风险应用；
3. DLP 命中统计；
4. 被阻断应用排行；
5. 异常上传排行；
6. 策略命中排行；
7. 处置建议。

---

# 7. 数据库设计

## 7.1 数据库选型

推荐：

```text
PostgreSQL：配置类、关系类、策略类、用户类数据
ClickHouse：高吞吐日志、流量元数据、事件数据、统计数据
Redis：缓存，不作为最终落库
```

Redis 只做缓存，不能作为最终数据存储。
所有最终数据必须进入 PostgreSQL 或 ClickHouse。

---

## 7.2 PostgreSQL 核心表

### system_init_state

```sql
CREATE TABLE system_init_state (
    id SERIAL PRIMARY KEY,
    initialized BOOLEAN NOT NULL DEFAULT FALSE,
    initialized_at TIMESTAMP,
    initialized_by VARCHAR(128),
    setup_version VARCHAR(64),
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

### network_interfaces

```sql
CREATE TABLE network_interfaces (
    id SERIAL PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    mac_address VARCHAR(64),
    role VARCHAR(32), -- lan / wan / mgmt / mirror
    ip_address VARCHAR(64),
    netmask VARCHAR(64),
    gateway VARCHAR(64),
    mtu INT DEFAULT 1500,
    speed_mbps INT,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

### api_credentials

```sql
CREATE TABLE api_credentials (
    id SERIAL PRIMARY KEY,
    provider VARCHAR(128) NOT NULL,
    credential_type VARCHAR(64), -- ai_api_key / feature_update_key / webhook_key
    encrypted_value TEXT NOT NULL,
    key_fingerprint VARCHAR(128),
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

### app_signatures

```sql
CREATE TABLE app_signatures (
    id BIGSERIAL PRIMARY KEY,
    app_id VARCHAR(128) NOT NULL,
    app_name VARCHAR(256),
    category VARCHAR(128),
    matcher_type VARCHAR(64), -- domain / sni / url / port / payload / ip
    matcher_value TEXT NOT NULL,
    risk_level VARCHAR(32),
    feature_version VARCHAR(64),
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT now()
);
```

### policy_rules

```sql
CREATE TABLE policy_rules (
    id BIGSERIAL PRIMARY KEY,
    policy_set_id BIGINT NOT NULL,
    name VARCHAR(256) NOT NULL,
    priority INT NOT NULL,
    user_group VARCHAR(128),
    device_group VARCHAR(128),
    app_category VARCHAR(128),
    app_id VARCHAR(128),
    time_range JSONB,
    risk_condition JSONB,
    dlp_condition JSONB,
    action VARCHAR(64), -- allow / block / rate_limit / alert
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);
```

---

## 7.3 ClickHouse 核心表

### flow_logs

```sql
CREATE TABLE flow_logs
(
    timestamp DateTime64(3),
    trace_id String,
    src_ip String,
    src_port UInt16,
    dst_ip String,
    dst_port UInt16,
    protocol String,
    bytes_up UInt64,
    bytes_down UInt64,
    packets_up UInt64,
    packets_down UInt64,
    duration_ms UInt64,
    user_id String,
    device_id String,
    app_id String,
    app_category String,
    risk_score UInt16,
    action String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, dst_ip, app_id);
```

### dns_logs

```sql
CREATE TABLE dns_logs
(
    timestamp DateTime64(3),
    trace_id String,
    src_ip String,
    user_id String,
    device_id String,
    query String,
    qtype String,
    answer String,
    app_id String,
    risk_level String,
    action String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, query);
```

### tls_logs

```sql
CREATE TABLE tls_logs
(
    timestamp DateTime64(3),
    trace_id String,
    src_ip String,
    dst_ip String,
    dst_port UInt16,
    sni String,
    ja3 String,
    ja4 String,
    alpn String,
    cert_subject String,
    cert_issuer String,
    app_id String,
    app_category String,
    action String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, src_ip, sni);
```

### policy_hit_logs

```sql
CREATE TABLE policy_hit_logs
(
    timestamp DateTime64(3),
    trace_id String,
    policy_id UInt64,
    policy_name String,
    src_ip String,
    user_id String,
    device_id String,
    app_id String,
    app_category String,
    risk_score UInt16,
    action String,
    reason String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, policy_id, src_ip);
```

### dlp_events

```sql
CREATE TABLE dlp_events
(
    timestamp DateTime64(3),
    trace_id String,
    user_id String,
    device_id String,
    src_ip String,
    dst_ip String,
    dst_domain String,
    app_id String,
    file_name String,
    file_type String,
    sensitive_type String,
    sensitive_count UInt32,
    risk_level String,
    action String,
    evidence_hash String,
    masked_excerpt String
)
ENGINE = MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp, user_id, sensitive_type);
```

---

# 8. Web 管理后台设计

## 8.1 页面结构

```text
/login
/setup
/dashboard
/assets/devices
/users
/applications
/policies
/dlp
/events
/reports
/ai-assistant
/system/network
/system/database
/system/feature-library
/system/api-keys
/system/audit
```

---

## 8.2 首页大屏

展示：

1. 当前吞吐量；
2. 当前在线用户数；
3. 当前活跃设备数；
4. 今日阻断次数；
5. 今日 DLP 命中次数；
6. 今日高风险事件；
7. 应用访问排行；
8. 用户风险排行；
9. 流量趋势图；
10. 策略命中趋势。

---

## 8.3 应用过滤页面

功能：

1. 按应用分类查看；
2. 搜索应用；
3. 添加自定义应用；
4. 查看应用命中特征；
5. 设置放行、阻断、限速；
6. 设置用户组差异化策略；
7. 设置时间段策略；
8. 查看命中日志。

---

## 8.4 DLP 页面

功能：

1. 敏感规则管理；
2. 文件类型规则；
3. 密钥检测规则；
4. 关键字规则；
5. DLP 事件检索；
6. DLP 命中趋势；
7. 证据脱敏查看；
8. 审计报告导出。

---

## 8.5 AI 助手页面

功能：

1. 自然语言生成策略；
2. 解释风险事件；
3. 生成日报；
4. 生成整改建议；
5. 查询某用户近期风险；
6. 查询某应用风险；
7. 将自然语言转换为规则草案。

---

# 9. 后端 API 设计

## 9.1 初始化 API

```text
GET  /api/setup/status
POST /api/setup/admin
POST /api/setup/network
POST /api/setup/database
POST /api/setup/feature-library
POST /api/setup/api-keys
POST /api/setup/dlp
POST /api/setup/default-policy
POST /api/setup/finish
```

## 9.2 策略 API

```text
GET    /api/policies
POST   /api/policies
GET    /api/policies/{id}
PUT    /api/policies/{id}
DELETE /api/policies/{id}
POST   /api/policies/{id}/enable
POST   /api/policies/{id}/disable
POST   /api/policies/compile
POST   /api/policies/publish
```

## 9.3 应用识别 API

```text
GET  /api/apps
GET  /api/apps/categories
POST /api/apps/custom
POST /api/apps/feature-library/upload
POST /api/apps/feature-library/update
GET  /api/apps/feature-library/versions
POST /api/apps/feature-library/rollback
```

## 9.4 事件查询 API

```text
GET /api/events/flows
GET /api/events/dns
GET /api/events/tls
GET /api/events/policy-hits
GET /api/events/dlp
GET /api/events/risk
```

## 9.5 AI API

```text
POST /api/ai/generate-policy
POST /api/ai/explain-event
POST /api/ai/generate-report
POST /api/ai/summarize-user-risk
POST /api/ai/summarize-app-risk
```

---

# 10. 性能实现方案

## 10.1 硬件建议

为了达到 10Gbps，建议最低配置：

| 部件   | 建议                  |
| ---- | ------------------- |
| 网卡   | 双口 10GbE，支持 RSS、多队列 |
| CPU  | 16 核以上，推荐 24 核以上    |
| 内存   | 64GB 起步，推荐 128GB    |
| 磁盘   | NVMe SSD，日志盘建议 RAID |
| 系统   | Linux               |
| 网卡驱动 | 支持 DPDK 或 AF_XDP 更好 |

---

## 10.2 数据面性能策略

1. 数据面与控制面分离；
2. 应用规则预编译；
3. 策略规则预编译；
4. 五元组流表缓存；
5. 用户、设备、策略缓存常驻内存；
6. 数据库写入异步化；
7. 日志批量写入；
8. 高风险事件实时写入；
9. 低风险流日志批量写入；
10. AI 只异步分析，不影响转发。

---

## 10.3 10Gbps 验收指标

建议设置如下验收标准：

| 指标          |            目标 |
| ----------- | ------------: |
| 大包吞吐        |      ≥ 10Gbps |
| 混合包吞吐       |       ≥ 8Gbps |
| 64B 小包吞吐    | 尽量接近 10GbE 上限 |
| 数据面 P99 延迟  |         < 5ms |
| 策略命中日志丢失    |             0 |
| DLP 高风险事件丢失 |             0 |
| 配置变更落库率     |          100% |
| 应用识别结果落库率   |          100% |
| 数据库批量写入延迟   |            秒级 |
| 策略热更新生效时间   |          < 5s |

---

# 11. 开发阶段计划

## 阶段一：需求冻结与原型设计，1 周

### 任务

1. 确定系统名称；
2. 确定部署模式；
3. 确定 10Gbps 性能指标；
4. 设计数据库；
5. 设计首次访问初始化流程；
6. 设计应用识别规则格式；
7. 设计策略模型；
8. 设计演示场景。

### 交付物

```text
需求说明书
系统架构图
数据库 ER 图
初始化流程图
策略模型说明
性能指标说明
```

---

## 阶段二：基础框架开发，2 周

### 后端

1. FastAPI / Go 后端框架；
2. 用户登录；
3. 权限管理；
4. 初始化向导 API；
5. PostgreSQL 接入；
6. ClickHouse 接入；
7. 配置加密存储；
8. 审计日志。

### 前端

1. 登录页；
2. Setup Wizard；
3. 首页布局；
4. 网络配置页面；
5. API Key 配置页面；
6. 数据库配置页面。

### 交付物

```text
可启动 Web 后台
首次访问初始化流程可用
配置可落库
API Key 可加密保存
```

---

## 阶段三：流量采集与元数据落库，2 周

### 任务

1. 采集五元组；
2. 解析 DNS；
3. 解析 HTTP 元数据；
4. 解析 TLS SNI；
5. 解析证书基础信息；
6. 生成 trace_id；
7. 写入 ClickHouse；
8. 前端展示流量日志。

### 交付物

```text
流量日志页面
DNS 日志页面
TLS 日志页面
基础流量统计大屏
```

---

## 阶段四：应用识别与应用过滤，2 周

### 任务

1. 导入应用识别特征库；
2. 特征库版本管理；
3. 域名规则匹配；
4. SNI 规则匹配；
5. 端口规则匹配；
6. URL 规则匹配；
7. L7 payload 规则匹配；
8. 应用分类管理；
9. 应用过滤策略；
10. 策略命中落库。

### 交付物

```text
应用识别结果
应用分类页面
应用过滤策略页面
策略命中日志
阻断/放行/限速演示
```

---

## 阶段五：零信任风险评分，1-2 周

### 任务

1. 用户识别；
2. 设备识别；
3. IP/MAC 绑定；
4. 用户组管理；
5. 设备风险标签；
6. 行为风险评分；
7. 用户风险画像；
8. 高风险用户排行；
9. 风险趋势图。

### 交付物

```text
用户画像页面
设备画像页面
风险评分引擎
风险排行榜
动态策略联动
```

---

## 阶段六：DLP 数据防泄漏，2 周

### 任务

1. 敏感字段识别；
2. 密钥识别；
3. 文件类型识别；
4. 文件上传检测；
5. 外部网盘上传检测；
6. 大流量外发检测；
7. 证据脱敏；
8. DLP 事件落库；
9. DLP 策略联动。

### 交付物

```text
DLP 规则页面
DLP 命中事件页面
敏感数据外发演示
阻断与审计报告
```

---

## 阶段七：AI 辅助能力，1-2 周

### 任务

1. AI API Key 管理；
2. 自然语言生成策略；
3. 风险事件解释；
4. 日志摘要；
5. 审计报告生成；
6. 敏感内容脱敏后调用 AI；
7. AI 调用审计落库。

### 交付物

```text
AI 策略助手
AI 风险解释
AI 日报/周报
AI 调用审计日志
```

---

## 阶段八：10Gbps 性能优化，2-3 周

### 任务

1. 网卡多队列；
2. CPU 绑核；
3. eBPF / AF_XDP 优化；
4. DPDK 可选适配；
5. 策略缓存优化；
6. 特征匹配优化；
7. ClickHouse 批量写入优化；
8. 压测脚本；
9. 性能报告。

### 交付物

```text
10Gbps 压测报告
系统性能监控页面
吞吐量曲线
CPU/内存/磁盘使用报告
```

---

## 阶段九：系统封装与比赛材料，1 周

### 任务

1. Docker Compose 部署；
2. 一键安装脚本；
3. 初始化说明；
4. 演示视频；
5. 答辩 PPT；
6. 系统设计文档；
7. 源代码整理；
8. 测试报告；
9. 用户手册。

### 交付物

```text
完整源代码
部署文档
设计文档
演示视频
测试报告
答辩 PPT
```

---

# 12. 推荐技术栈

## 后端

```text
Go / Rust：高性能数据面和策略引擎
Python FastAPI：管理面、AI 接入、报告生成
PostgreSQL：配置数据库
ClickHouse：日志与事件数据库
Redis：缓存
```

如果团队开发能力有限，建议：

```text
数据面：Go + eBPF/AF_XDP
管理面：Python FastAPI
前端：Vue3 + ECharts
数据库：PostgreSQL + ClickHouse
```

---

## 前端

```text
Vue3
TypeScript
Element Plus
ECharts
Monaco Editor
```

---

## 流量处理

```text
eBPF
AF_XDP
nftables
tc
DPDK，可作为高性能增强版本
Zeek，可用于旁路审计模式
```

---

## AI

```text
云端大模型 API
或本地轻量模型
```

AI 模块必须支持关闭。
关闭后系统仍然可以完成应用过滤、DLP、零信任评分和审计。

---

# 13. 比赛演示设计

## 演示一：首次部署初始化

展示：

1. 第一次访问系统；
2. 自动进入初始化向导；
3. 选择 LAN/WAN 网卡；
4. 填写 API Key；
5. 导入应用识别特征库；
6. 创建管理员；
7. 完成初始化；
8. 进入后台大屏。

---

## 演示二：应用过滤

场景：

```text
学生用户访问短视频应用
系统识别应用分类
命中“上课时间禁止短视频”策略
系统阻断访问
记录策略命中日志
```

展示点：

1. 应用识别；
2. 策略命中；
3. 阻断页面；
4. 数据库日志；
5. 大屏统计变化。

---

## 演示三：DLP 外发阻断

场景：

```text
办公用户向外部网盘上传包含手机号、身份证号或 API Key 的文件
系统识别敏感数据
触发 DLP 策略
阻断上传
生成审计事件
```

展示点：

1. 敏感字段识别；
2. 外发目标识别；
3. 脱敏证据；
4. DLP 事件；
5. AI 解释风险。

---

## 演示四：零信任风险评分

场景：

```text
未知设备在非工作时间访问高风险应用，并产生大流量上传
```

系统动作：

```text
风险分升高
触发高风险策略
限速或阻断
管理员收到告警
```

---

## 演示五：AI 生成策略

管理员输入：

```text
工作日 8 点到 18 点禁止学生访问游戏和短视频，教师不受限制。
```

AI 生成策略草案，管理员确认后生效。

---

# 14. 项目创新点总结

## 创新点 1：传统 AC 升级为零信任安全治理

系统不是静态封禁，而是根据用户、设备、应用、时间、行为、风险动态决策。

## 创新点 2：应用识别与 DLP 联动

不仅知道用户访问了什么应用，还能判断是否存在敏感数据外发。

## 创新点 3：加密流量下的元数据识别

在不解密 HTTPS 的情况下，利用 DNS、SNI、证书、指纹、流量行为完成应用识别和异常判断。

## 创新点 4：AI 辅助策略与审计

AI 不替代安全引擎，而是帮助管理员生成策略、解释事件、生成报告，降低运维门槛。

## 创新点 5：数据库驱动的可审计架构

所有配置、策略、事件、识别结果、风险评分、AI 调用均落库，便于追溯、审计和复盘。

## 创新点 6：面向 10Gbps 的高性能架构

通过数据面与控制面分离、内存策略缓存、批量写库、eBPF/AF_XDP/DPDK 等机制支撑高吞吐处理。

---

# 15. 最终交付清单

```text
1. 系统源代码
2. 前端管理平台
3. 后端 API 服务
4. 数据面处理程序
5. 应用识别特征库导入模块
6. 策略引擎
7. DLP 检测模块
8. 零信任风险评分模块
9. AI 辅助分析模块
10. PostgreSQL 数据库脚本
11. ClickHouse 数据库脚本
12. Docker Compose 部署文件
13. 一键安装脚本
14. 初始化向导
15. 用户手册
16. 管理员手册
17. 系统设计文档
18. 性能测试报告
19. 演示视频
20. 答辩 PPT
```

---

# 16. 建议最终题目表述

建议最终参赛题目写成：

**基于零信任与 DLP 的智能上网行为安全管理系统**

副标题可以写：

**面向 10Gbps 高速网络的应用识别、数据防泄漏与 AI 辅助安全治理平台**

这样比“AC 上网行为管理”更有比赛感，也更符合 A-ST 对创意、技术、应用、设计和效果的评分逻辑。

[1]: https://www.openappfilter.com/ "OAF - Home"
