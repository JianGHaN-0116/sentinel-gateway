# Sentinel Gateway

## 基于零信任与 DLP 的智能上网行为安全管理系统

面向 10Gbps 高速网络的应用识别、数据防泄漏与 AI 辅助安全治理平台。

---

## 目录

1. [系统概述](#1-系统概述)
2. [快速部署](#2-快速部署)
3. [首次初始化向导](#3-首次初始化向导)
4. [功能模块详解](#4-功能模块详解)
   - [4.1 态势大屏](#41-态势大屏)
   - [4.2 应用识别](#42-应用识别)
   - [4.3 策略管理](#43-策略管理)
   - [4.4 DLP 数据防泄漏](#44-dlp-数据防泄漏)
   - [4.5 事件日志](#45-事件日志)
   - [4.6 AI 安全助手](#46-ai-安全助手)
   - [4.7 用户管理](#47-用户管理)
   - [4.8 资产设备](#48-资产设备)
   - [4.9 审计报告](#49-审计报告)
5. [系统管理](#5-系统管理)
   - [5.1 网络配置](#51-网络配置)
   - [5.2 数据库配置](#52-数据库配置)
   - [5.3 特征库管理](#53-特征库管理)
   - [5.4 API 密钥管理](#54-api-密钥管理)
   - [5.5 审计日志](#55-审计日志)
   - [5.6 修改密码](#56-修改密码)
6. [部署模式说明](#6-部署模式说明)
7. [特征库管理](#7-特征库管理)
8. [API 接口参考](#8-api-接口参考)
9. [技术架构](#9-技术架构)
10. [常见问题](#10-常见问题)

---

## 1. 系统概述

Sentinel Gateway 面向校园网、企业网、实验室网的智能安全治理网关，融合以下核心能力：

- **应用识别与访问控制** — 基于 311 个应用的 DNS/SNI/端口/L7 特征库进行分类和过滤
- **零信任风险评估** — 按用户、设备、应用、时间、行为动态评分 (0-100)
- **DLP 数据防泄漏** — 检测身份证、手机号、API Key、私钥、源代码等敏感数据外发
- **AI 安全助手** — 自然语言生成策略、风险事件解释、安全报告自动生成
- **全量数据落库** — PostgreSQL 存储配置，ClickHouse 存储高吞吐日志和事件

**技术栈**：Python FastAPI + Vue3 + Element Plus + Go 数据面 + ClickHouse + PostgreSQL + Redis

---

## 2. 快速部署

### 2.1 环境要求

| 组件 | 最低要求 |
|------|----------|
| Docker | 20.10+ |
| Docker Compose | v2.x |
| 内存 | 8 GB 可用 |
| 磁盘 | 20 GB 可用 |
| 网卡 | 至少 1 个物理网口 (千兆推荐，10GbE 最佳) |

### 2.2 一键部署

```bash
# 1. 安装环境依赖（Docker、Docker Compose 等）
sudo bash deploy/scripts/setup_env.sh

# 2. 一键启动系统
bash deploy/scripts/start.sh
```

> ⚠️ **启动后请通过 Web 界面完成全部配置** — 不要手动编辑 `deploy/configs/dataplane.yaml`。
> 浏览器访问 **http://localhost:8000/**，系统自动进入[初始化向导](#3-首次初始化向导)，
> 在其中完成管理员创建、网卡绑定、数据库配置、特征库导入等全部设置。

**或者手动部署：**

```bash
# 1. 克隆并进入项目
cd sentinel-gateway

# 2. 创建环境变量
cp deploy/.env.example .env

# 3. 构建并启动
docker compose up -d

# 4. 查看状态
docker compose ps
```

### 2.3 服务端口

| 服务 | 端口 | 说明 |
|------|------|------|
| Web 管理界面 | 8000 | 前端 + API |
| PostgreSQL | 5432 | 配置数据库 (仅本地) |
| ClickHouse HTTP | 8123 | 分析查询接口 (仅本地) |
| ClickHouse Native | 9000 | 批量写入接口 (仅本地) |
| Redis | 6379 | 缓存 (仅本地) |

### 2.4 停止系统

```bash
docker compose down           # 停止但保留数据
docker compose down -v        # 停止并清除所有数据
```

---

## 3. 首次初始化向导

> ⚠️ **所有系统配置（网卡、数据库、特征库等）均需通过此向导完成**，无需编辑任何 YAML 配置文件。

首次访问 **http://localhost:8000/** 后，浏览器自动跳转至初始化向导。该向导共 8 步，**不可跳过，不可返回修改**（后续在系统设置中修改）。

### 第 1 步：创建系统管理员

| 字段 | 要求 |
|------|------|
| 管理员用户名 | 3-128 字符，字母数字下划线 |
| 管理员密码 | **12 位以上**，必须含大小写字母、数字、特殊字符 |
| 邮箱 / 手机号 | 可选 |

> 示例密码：`Sentinel@2024!`

### 第 2 步：选择部署模式

三种模式可选（详见[第 6 节](#6-部署模式说明)）：

| 模式 | 说明 |
|------|------|
| **透明网桥** | 部署在交换机与路由器之间，可阻断限速 |
| **路由网关** | 作为默认网关，支持 NAT/DHCP/DNS 代理 |
| **旁路审计** | 交换机镜像流量，只能审计告警不能阻断 |

### 第 3 步：配置网卡

系统自动扫描物理网卡，显示：

- 🟢/🔴 链路通断状态
- MAC 地址
- 速率 (Mbps)

**网桥/路由模式**：必选 LAN 口 + WAN 口，两者不能相同。

**旁路审计模式**：只需选镜像口。在交换机上配置端口镜像（SPAN），将内外网流量复制到该网卡。

### 第 4 步：配置数据库

| 数据库 | 关键字段 | 默认值 |
|--------|----------|--------|
| PostgreSQL | 主机地址 | `postgresql` |
| PostgreSQL | 端口 | `5432` |
| PostgreSQL | 用户名 | `sentinel` |
| PostgreSQL | 密码 | `sentinel` |
| ClickHouse | 主机地址 | `clickhouse` |
| ClickHouse | Native 端口 | `9000` |
| ClickHouse | HTTP 端口 | `8123` |
| ClickHouse | 用户名 | `sentinel` |
| ClickHouse | 密码 | `sentinel` |

> Docker 环境下以上默认值直接使用，不需要修改。系统会将此配置持久化到数据库中，
> 后续可通过「系统设置 → 数据库配置」页面查看（密码已脱敏）。

### 第 5 步：配置特征库

两种方式：

1. **上传 .bin 文件** — 选择本地的 OpenAppFilter .bin 特征库文件，系统自动解析导入
2. **远程更新 URL** — 填写远程特征库地址，系统定期自动下载更新（可选）

系统内置支持 OpenAppFilter v3.0 格式的特征库（如 `feature3.0_cn_20260410-free.bin`）。

### 第 6 步：配置 AI

可选配置。关闭后，系统仍可完成应用过滤、DLP 和零信任评分。

| 字段 | 说明 |
|------|------|
| 服务类型 | 云端 API 或本地模型 |
| API Base URL | 如 `https://api.openai.com/v1` |
| API Key | **加密存储，日志永不打印** |
| 默认模型 | 如 `gpt-4o` |
| 调用前脱敏 | 建议开启，敏感内容先脱敏再发送 |

### 第 7 步：选择 DLP 模板

6 种内置模板：

| 模板 | 适用场景 |
|------|----------|
| 个人隐私保护 | 身份证、手机号、邮箱、银行卡 |
| 企业数据防泄漏 | API Key、私钥、数据库导出、内部文档 |
| 高校办公网络 | 综合检测，适合校园环境 |
| 实验室代码保护 | SSH Key、Git 凭证、云平台 AK/SK |
| 宽松审计 | 仅记录不阻断 |
| 严格阻断 | 所有敏感数据外发一律阻断 |

### 第 8 步：选择默认策略

| 模式 | 行为 |
|------|------|
| 宽松模式 | 默认放行，只记录高风险行为 |
| 平衡模式 | 阻断明显违规，记录中低风险 |
| 严格模式 | 高风险应用和外发直接阻断 |
| 仅审计模式 | 不阻断，只记录和告警 |

---

## 4. 功能模块详解

### 4.1 态势大屏

实时展示全网安全态势：

| 指标 | 说明 |
|------|------|
| 当前吞吐量 | 最近 10 秒平均 Mbps |
| 在线用户数 | 最近 5 分钟活跃用户 |
| 活跃设备数 | 最近 5 分钟活跃设备 |
| 今日阻断次数 | 今日累计策略阻断数 |
| DLP 命中次数 | 今日累计敏感数据命中 |
| 高风险事件 | 今日高风险 (≥60 分) 事件数 |

**图表**：流量趋势 (24h) + 策略命中趋势 + 应用流量排行 TOP 20 + 用户风险排行 TOP 20

数据每 10 秒自动刷新。

### 4.2 应用识别

- **按分类查看**：19 个内置分类（即时通讯、短视频、游戏、购物、金融等）
- **搜索过滤**：按应用名/ID、分类、风险等级筛选
- **自定义应用**：手动添加规则（域名/SNI/端口/IP/URL 匹配方式）
- **特征库管理**：上传 .bin 文件、版本回滚、签名统计（详见[第 7 节](#7-特征库管理)）

### 4.3 策略管理

#### 策略创建

支持 10 种匹配条件：

| 条件类型 | 示例 |
|----------|------|
| 用户组 | `学生`、`办公职员` |
| 设备组 | `机房`、`实验室` |
| 源 IP / 网段 | `192.168.1.0/24` |
| 目标域名 | `*.douyin.com` |
| 应用分类 | `online_game`、`short_video` |
| 具体应用 ID | `3001` (抖音) |
| 时间段 | 周一至周五 08:00-17:30 |
| 风险分范围 | 最低 60 分以上 |

#### 策略动作

| 动作 | 说明 |
|------|------|
| 放行 | 正常转发 |
| 阻断 | 丢弃数据包 |
| 限速 | 限制带宽 |
| 告警 | 记录事件并通知 |
| 仅审计 | 只记录不干预 |
| 隔离 | 隔离设备 |

#### 策略生命周期

```
新建/编辑 → 编译 (compile) → 发布到数据面 (publish) → 生效
```

点击「编译策略」将规则序列化为数据面格式，点击「发布」推送至数据面引擎。

### 4.4 DLP 数据防泄漏

#### 检测方式

| 方式 | 适用场景 |
|------|----------|
| 正则匹配 | 身份证号、手机号、银行卡等 |
| 关键字 | 密码字段名、保密词、内部项目名 |
| 密钥模式 | AK/SK、API Token、SSH 私钥 |
| 文件类型 | .sql、.csv、.xlsx 等 |

#### 敏感类型

- 身份证号 (`id_card`)
- 手机号 (`phone`)
- 邮箱 (`email`)
- 银行卡号 (`bank_card`)
- API Token (`token`)
- 云平台 AK/SK (`ak_sk`)
- SSH/RSA 私钥 (`private_key`)
- 内部文档关键词 (`internal_doc`)
- 源代码 (`source_code`)
- 数据库导出文件 (`db_export`)

#### 脱敏规则

DLP 命中后证据自动脱敏保存，例如：

```
身份证: 3701**********1234
手机号: 138****5678
Token:  sk-****...****
```

#### 处理动作

- **阻断** — 立即中断连接
- **告警** — 记录事件通知管理员
- **仅审计** — 只记录不做干预

### 4.5 事件日志

5 种日志类型，支持时间范围和源 IP 筛选：

| 日志类型 | 记录内容 |
|----------|----------|
| 流量日志 | 五元组 + 字节/包计数 + 时长 + 用户/设备/应用 + 风险分 + 动作 |
| DNS 日志 | 查询域名 + 类型 + 解析结果 + 应用识别 |
| TLS 日志 | SNI + JA3/JA4 指纹 + ALPN + 证书信息 |
| 策略命中 | 命中策略 ID + 名称 + 触发原因 |
| 风险事件 | 风险分 ≥ 60 的高风险流量记录 |

### 4.6 AI 安全助手

#### 自然语言生成策略

输入：`"工作日 8 点到 18 点禁止学生访问游戏和短视频，教师不受限制"`

AI 自动生成结构化策略草案（匹配条件 + 动作），管理员确认后生效。

#### 风险事件解释

输入 DLP 命中或高风险流量的描述，AI 输出：风险来源分析 + 根因分析 + 处置建议。

#### 生成安全报告

支持日报、周报、月报。

### 4.7 用户管理

- **自动发现**：数据面引擎通过 MAC-IP 绑定、DHCP 等自动识别用户
- **手动创建**：可手动添加用户（用户名、角色、用户组、部门）
- **用户组**：关联策略引擎的 `user_group` 匹配条件
- **风险画像**：显示每个用户的实时风险分和历史违规数

### 4.8 资产设备

- 自动发现网络中的终端设备（MAC/主机名/设备类型）
- 信任/隔离管理
- 设备风险评分

### 4.9 审计报告

支持日报、周报、月报的生成和查看。

---

## 5. 系统管理

### 5.1 网络配置

> 所有网卡配置在[初始化向导](#3-首次初始化向导)中完成，无需手动编辑任何配置文件。
> 初始化后可在本页面修改网卡角色和查看实时状态。

显示已配置网卡的实时信息：
- 网卡名称 + MAC 地址
- 角色（LAN/WAN/管理口/镜像口）
- 链路状态（🟢已连接 / 🔴离线）
- RX/TX 实时流量

可在页面中修改网卡角色（如将某网卡切换到镜像口），修改立即生效。

### 5.2 数据库配置

查看 PostgreSQL 和 ClickHouse 的连接信息（密码已脱敏）。

### 5.3 特征库管理

- **上传** — 选择 .bin 特征库文件，自动解析并导入
- **版本管理** — 查看历史版本列表
- **回滚** — 一键回滚到历史版本
- **统计** — 活跃应用数、签名数、分类分布

### 5.4 API 密钥管理

- 支持类型：AI API Key、特征库更新密钥、Webhook 密钥
- 所有密钥加密存储，前端不回显完整内容
- 支持添加和删除

### 5.5 审计日志

所有管理操作全量记录：

- 操作人 + 操作类型 + 资源类型 + 详情
- 支持按操作人/操作/资源类型筛选
- 自动记录初始化过程中的每一步操作

### 5.6 修改密码

右上角头像菜单 → 修改密码。需输入当前密码验证。

---

## 6. 部署模式说明

### 6.1 透明网桥模式（推荐）

```
内网交换机 → LAN口 [Sentinel Gateway] WAN口 → 出口路由器 → 互联网
```

| 特点 | 说明 |
|------|------|
| 网络改造成本 | 极低，只需将设备串入链路 |
| 阻断能力 | 可以阻断、限速 |
| DHCP 改动 | 无 |
| 推荐场景 | 比赛演示、企业办公网 |

### 6.2 路由网关模式

```
终端(默认网关=Sys LAN IP) → LAN口 [Sentinel Gateway] WAN口 → 上级路由
```

| 特点 | 说明 |
|------|------|
| 管控能力 | 最强（支持 NAT/DHCP/DNS 代理） |
| 网络改造成本 | 需要修改终端默认网关 |
| 推荐场景 | 新建网络、实验室网 |

### 6.3 旁路审计模式

```
交换机镜像口(SPAN) → 镜像网卡 [Sentinel Gateway]
        ↑
内网交换机 ──→ 出口路由器
```

| 特点 | 说明 |
|------|------|
| 阻断能力 | 不能直接阻断 |
| 网络影响 | 零（不影响现有业务） |
| 推荐场景 | 第一阶段部署、轻量审计 |

交换机配置命令示例（Cisco）：

```
Switch(config)# monitor session 1 source interface gi0/1 both
Switch(config)# monitor session 1 destination interface gi0/24
```

---

## 7. 特征库管理

### 7.1 特征库格式

系统兼容 OpenAppFilter v3.0 格式的特征库文件（`.bin`）。该文件是 gzip 压缩的 TAR 归档，内含：

- `feature.cfg` — 应用识别规则文件
- `app_icons/` — PNG 格式应用图标

### 7.2 规则格式

```
<app_id> <app_name>:[proto;sport;dport;host;request;dict;search;ignore]
```

支持的匹配维度：

| 维度 | 说明 | 示例 |
|------|------|------|
| 域名 (`host`) | SNI/DNS/HTTP Host 匹配 | `douyin`, `*.qq.com` |
| 端口 (`dport`) | 单个端口或范围 | `443`, `6000-9000` |
| L7 负载 (`dict`) | 字节偏移量匹配 | `01:f1\|02:03` |
| URL 路径 (`request`) | HTTP Request URI | `/mmtls`, `/sgame/` |
| 搜索字符串 (`search`) | L7 payload 搜索 | `amemv.com` |

### 7.3 导入方式

- **Web UI** — 初始化向导第 5 步，或系统管理 → 特征库管理
- **CLI** — `python -m app.services.import_cli import feature.bin`

---

## 8. API 接口参考

### 8.1 初始化

```
GET  /api/setup/status         系统初始化状态
GET  /api/setup/interfaces      扫描物理网卡
POST /api/setup/admin           创建管理员
POST /api/setup/network         配置网络
POST /api/setup/database        配置数据库
POST /api/setup/feature-library 配置特征库
POST /api/setup/ai              配置 AI
POST /api/setup/dlp             配置 DLP
POST /api/setup/default-policy  默认策略
POST /api/setup/finish          完成初始化
```

### 8.2 认证

```
POST /api/auth/login            登录 (返回 access + refresh token)
POST /api/auth/refresh          刷新 token
GET  /api/auth/me               当前用户信息
POST /api/auth/logout           退出
PUT  /api/auth/me/password      修改密码
```

### 8.3 Dashboard

```
GET /api/dashboard/metrics      实时指标
GET /api/dashboard/app-ranking  应用排行
GET /api/dashboard/user-risk-ranking  用户风险排行
GET /api/dashboard/traffic-trend      流量趋势
GET /api/dashboard/policy-hit-trend   策略命中趋势
```

### 8.4 策略

```
GET    /api/policies            策略列表
POST   /api/policies            创建策略
GET    /api/policies/{id}       策略详情
PUT    /api/policies/{id}       更新策略
DELETE /api/policies/{id}       删除策略
POST   /api/policies/{id}/enable   启用
POST   /api/policies/{id}/disable  禁用
POST   /api/policies/compile    编译
POST   /api/policies/publish    发布

GET    /api/policies/sets       策略集列表
POST   /api/policies/sets       创建策略集
DELETE /api/policies/sets/{id}  删除策略集
```

### 8.5 应用识别

```
GET  /api/apps                  应用列表 (支持过滤)
GET  /api/apps/categories       分类列表
POST /api/apps/custom           创建自定义应用
DELETE /api/apps/custom/{id}    删除自定义应用
GET  /api/apps/feature-library/versions   版本列表
POST /api/apps/feature-library/upload     上传特征库
POST /api/apps/feature-library/update     远程更新
POST /api/apps/feature-library/rollback/{id}  回滚版本
GET  /api/apps/feature-library/stats      签名统计
```

### 8.6 DLP

```
GET    /api/dlp/groups          规则组列表
POST   /api/dlp/groups          创建规则组
GET    /api/dlp/rules           规则列表
POST   /api/dlp/rules           创建规则
PUT    /api/dlp/rules/{id}      更新规则
DELETE /api/dlp/rules/{id}      删除规则
POST   /api/dlp/rules/{id}/enable  启用
POST   /api/dlp/rules/{id}/disable 禁用
GET    /api/dlp/events          DLP 事件查询
GET    /api/dlp/templates       模板列表
```

### 8.7 事件日志

```
GET /api/events/flows           流量日志 (8 个筛选参数)
GET /api/events/dns             DNS 日志
GET /api/events/tls             TLS 日志
GET /api/events/policy-hits     策略命中日志
GET /api/events/risk            风险事件 (risk_score ≥ 60)
```

### 8.8 AI

```
POST /api/ai/generate-policy    自然语言生成策略
POST /api/ai/explain-event      解释风险事件
POST /api/ai/generate-report    生成报告
GET  /api/ai/status             AI 配置状态
```

### 8.9 系统管理

```
GET  /api/system/network/interfaces  网络配置 (含实时 RX/TX)
PUT  /api/system/network/interfaces/{id}  更新接口
GET  /api/system/database            数据库配置
GET  /api/system/api-keys            API 密钥列表
POST /api/system/api-keys            添加密钥
DELETE /api/system/api-keys/{id}     删除密钥
GET  /api/system/audit              审计日志 (可筛选)
GET  /api/system/health             系统健康 (无需鉴权)
```

### 8.10 用户与设备

```
GET    /api/users               用户列表
POST   /api/users               创建用户
DELETE /api/users/{id}          删除用户

GET    /api/devices             设备列表
POST   /api/devices/{id}/quarantine  隔离设备
POST   /api/devices/{id}/trust      信任设备
```

---

## 9. 技术架构

```
┌────────────────────────────────────────────┐
│                   Vue3 前端                  │
│          Element Plus + ECharts             │
└──────────────────┬─────────────────────────┘
                   │ HTTP
┌──────────────────▼─────────────────────────┐
│         FastAPI 管理面 (Python)              │
│  9 个 API 路由器  │  Pydantic 校验         │
│  JWT 认证         │  Fernet 加密存储       │
└──────┬───────────────┬─────────────────────┘
       │               │
  ┌────▼────┐    ┌─────▼──────┐
  │PostgreSQL│    │ ClickHouse │
  │ (配置)   │    │ (日志/事件) │
  └─────────┘    └────────────┘
       │
  ┌────▼────┐
  │  Redis  │
  │ (缓存)  │
  └─────────┘

┌──────────────────────────────────────────┐
│     Go 数据面引擎 (10Gbps)                 │
│  捕获 → 流表 → 分类 → 策略 → DLP → 风险  │
│    AF_XDP/eBPF  │  clickhouse-go writer   │
└──────────────────────────────────────────┘
```

### 组件

| 组件 | 语言 | 职责 |
|------|------|------|
| 管理 API | Python FastAPI | 配置管理、策略 CRUD、日志查询、AI 接入 |
| 数据面引擎 | Go | 高性能数据包处理、应用分类、策略执行、DLP 检测 |
| 前端 | Vue3 + TS + Element Plus | 管理界面、初始化向导、可视化大屏 |
| PostgreSQL | - | 配置表、用户表、策略表、审计日志 |
| ClickHouse | - | 流量日志、DNS/TLS 日志、DLP 事件、策略命中 |
| Redis | - | 缓存、会话 |

---

## 10. 常见问题

### Q: 初始化后如何修改配置？

系统设置中的对应页面可修改网络、数据库、API 密钥、特征库等。审计日志会记录所有修改操作。

### Q: 如何重置系统？

```bash
# 进入 PostgreSQL 清空所有配置表
docker exec -i sentinel-postgresql psql -U sentinel -d sentinel_gateway << 'SQL'
TRUNCATE TABLE system_init_state, admin_users, admin_auth_methods,
  network_interfaces, network_roles, network_runtime_state,
  database_config, retention_policy, api_credentials,
  ai_provider_config, ai_prompt_templates, ai_call_audit_log,
  app_feature_sources, app_feature_versions, app_signatures, custom_apps,
  policy_sets, policy_rules, dlp_rules, dlp_rule_groups,
  network_users, network_devices, user_device_bindings, system_audit_log
RESTART IDENTITY CASCADE;
SQL

# 重启管理服务
docker compose restart management-api
```

### Q: 特征库在哪里获取？

- 初始化向导第 5 步中上传 .bin 特征库文件即可
- 可从 [www.openappfilter.com](https://www.openappfilter.com) 获取最新版本

### Q: 数据库密码在哪里改？

- 默认密码：`sentinel`
- 生产环境请在 `.env` 中修改 `SENTINEL_PG_PASSWORD` 和 `SENTINEL_CH_PASSWORD`

### Q: 如何查看容器日志？

```bash
docker compose logs -f management-api    # API 日志
docker compose logs -f postgresql        # PostgreSQL 日志
docker compose logs -f clickhouse        # ClickHouse 日志
```

### Q: AI 必须配置吗？

不是必须的。AI 模块可完全关闭，系统仍能完整运行应用过滤、DLP 检测和零信任评分。AI 仅用于辅助生成策略草案、解释事件和生成报告。

### Q: 数据面引擎如何启动？

数据面引擎随 `docker compose up -d` 自动启动，无需手动编译。
容器启动后自动连接 PostgreSQL 加载策略规则，并等待包捕获就绪。

如需单独开发或调试数据面：

```bash
cd backend/dataplane
make ebpf    # 编译 eBPF 程序
make build   # 编译 Go 引擎
make run     # 需要 root 权限 (cap_net_raw, cap_sys_admin)
```

### Q: 性能目标？

| 指标 | 目标 |
|------|------|
| 大包吞吐 | ≥ 10Gbps |
| 混合包吞吐 | ≥ 8Gbps |
| 数据面 P99 延迟 | < 5ms |
| 策略热更新 | < 5s |

---

## 项目结构

```
sentinel-gateway/
├── backend/
│   ├── management/          # FastAPI 管理面
│   │   ├── app/
│   │   │   ├── api/         # 9 个 API 路由器
│   │   │   ├── core/        # 配置/数据库/安全/认证
│   │   │   ├── models/      # PostgreSQL ORM 模型
│   │   │   ├── schemas/     # Pydantic 校验
│   │   │   └── services/    # 特征库解析/导入
│   │   └── Dockerfile
│   └── dataplane/           # Go 高性能数据面
│       ├── capture/         # AF_XDP/eBPF 包捕获
│       ├── classifier/      # 应用分类引擎 + OAF 解析器
│       ├── dlp/             # DLP 检测
│       ├── engine/          # 热路径处理管道
│       ├── flow/            # 流表
│       ├── output/          # 异步 ClickHouse 写入
│       ├── policy/          # 策略引擎
│       ├── risk/            # 零信任风险评分
│       └── Dockerfile
├── database/
│   ├── postgresql/          # PostgreSQL DDL
│   ├── clickhouse/          # ClickHouse DDL
│   └── feature_library/     # 内置特征库文件
├── frontend/                # Vue3 + TypeScript 前端
│   └── src/
│       ├── api/             # HTTP 客户端
│       ├── layouts/         # 主布局 (含修改密码)
│       ├── pages/           # 17 个页面
│       ├── router/          # 路由 (含初始化守卫)
│       ├── stores/          # Pinia 状态管理
│       └── styles/          # 全局样式
├── deploy/
│   ├── docker/              # Docker Compose (6 服务)
│   ├── scripts/             # 部署脚本
│   └── configs/             # 数据面配置
└── docs/                    # 文档
```

---

**项目版本**: 1.0.0  
**特征库版本**: v26.4.10 (311 应用 / 457 条签名)  
**许可证**: 专有软件 — 仅供比赛演示使用
