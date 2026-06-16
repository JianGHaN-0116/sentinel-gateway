#!/bin/bash
# Sentinel Gateway — 一键启动脚本
# ================================
# 自动创建 .env、构建镜像、启动服务、等待就绪
#
# 用法:
#   cd sentinel-gateway
#   bash deploy/scripts/start.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# ─── 定位项目根目录 ──────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_DIR"

log_info "项目目录: $PROJECT_DIR"

# Docker 必须可写
export DOCKER_CONFIG="${DOCKER_CONFIG:-/tmp/.docker-config}"
mkdir -p "$DOCKER_CONFIG"

# ─── 前置检查 ────────────────────────────────────────────────────────

check_prereq() {
    if ! command -v "$1" &>/dev/null; then
        log_error "$1 未安装。请先运行: sudo bash deploy/scripts/setup_env.sh"
        exit 1
    fi
}

check_prereq docker

if ! docker compose version &>/dev/null 2>&1; then
    log_error "Docker Compose 插件不可用。请先运行: sudo bash deploy/scripts/setup_env.sh"
    exit 1
fi

log_ok "Docker 已安装: $(docker --version)"
log_ok "Compose 可用:   $(docker compose version)"

# ─── 内核检查（eBPF 提示）────────────────────────────────────────────

KERNEL_MAJOR=$(uname -r | cut -d. -f1)
KERNEL_MINOR=$(uname -r | cut -d. -f2)
if [ "$KERNEL_MAJOR" -lt 5 ] || { [ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -lt 4 ]; }; then
    log_warn "内核 $(uname -r) < 5.4，AF_XDP 不可用，自动降级 AF_PACKET"
fi

# ─── 创建 .env 文件 ──────────────────────────────────────────────────

if [ ! -f .env ]; then
    log_info "创建 .env 配置文件..."
    if [ -f deploy/.env.example ]; then
        cp deploy/.env.example .env
        # 生成随机密钥
        if command -v openssl &>/dev/null; then
            SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
            ENCRYPTION_KEY=$(openssl rand -hex 32)
            sed -i "s/change-me-to-a-random-64-char-string/$SECRET_KEY/" .env
            sed -i "s/change-me-to-a-random-64-char-hex-string/$ENCRYPTION_KEY/" .env
        fi
        log_ok ".env 已创建（含随机密钥）"
    else
        log_warn "deploy/.env.example 不存在，跳过 .env 创建"
    fi
else
    log_ok ".env 已存在"
fi

# ─── 创建必要的目录 ─────────────────────────────────────────────────

mkdir -p deploy/configs

# ─── 构建并启动容器 ──────────────────────────────────────────────────

echo ""
log_info "正在构建 Docker 镜像..."
log_info "这可能需要 5-10 分钟（首次构建）"
echo ""

log_info "构建 dataplane 镜像（包含 eBPF/XDP 编译）..."
docker compose build dataplane 2>&1 | tail -1

log_info "构建 management-api 镜像（强制无缓存）..."
docker compose build --no-cache management-api 2>&1 | tail -3

log_info "构建 frontend 镜像..."
docker compose build frontend 2>&1 | tail -3

log_ok "核心镜像构建完成"

log_info "启动所有服务..."
docker compose up -d postgresql clickhouse redis management-api frontend 2>&1
echo ""

# ─── 等待服务就绪 ────────────────────────────────────────────────────

log_info "等待服务就绪（最多 120 秒）..."

# PostgreSQL
log_info "检查 PostgreSQL..."
for i in $(seq 1 30); do
    if docker exec sentinel-postgresql pg_isready -U sentinel -d sentinel_gateway &>/dev/null 2>&1; then
        log_ok "PostgreSQL 就绪"
        break
    fi
    if [ "$i" -eq 30 ]; then
        log_warn "PostgreSQL 未在预期时间内就绪，继续等待其他服务..."
        break
    fi
    sleep 2
done

# ClickHouse
log_info "检查 ClickHouse..."
for i in $(seq 1 30); do
    if docker exec sentinel-clickhouse clickhouse-client --user sentinel --password "${SENTINEL_CH_PASSWORD:-sentinel}" --query "SELECT 1" &>/dev/null 2>&1; then
        log_ok "ClickHouse 就绪"
        break
    fi
    if [ "$i" -eq 30 ]; then
        log_warn "ClickHouse 未在预期时间内就绪，继续..."
        break
    fi
    sleep 2
done

# Redis
log_info "检查 Redis..."
for i in $(seq 1 15); do
    if docker exec sentinel-redis redis-cli ping &>/dev/null 2>&1; then
        log_ok "Redis 就绪"
        break
    fi
    [ "$i" -eq 15 ] && log_warn "Redis 未就绪，继续..."
    sleep 2
done

# Management API
log_info "检查 Management API..."
for i in $(seq 1 30); do
    if curl -sf http://localhost:8000/api/system/health &>/dev/null; then
        log_ok "Management API 就绪"
        break
    fi
    if [ "$i" -eq 30 ]; then
        log_warn "Management API 未在预期时间内就绪，请检查日志: docker compose logs management-api"
        break
    fi
    sleep 2
done

# Dataplane
log_info "检查 Dataplane..."
for i in $(seq 1 15); do
    DP_STATUS=$(docker inspect sentinel-dataplane --format='{{.State.Status}}' 2>/dev/null || echo "unknown")
    if [ "$DP_STATUS" = "running" ]; then
        log_ok "Dataplane 运行中"
        break
    fi
    [ "$i" -eq 15 ] && log_warn "Dataplane 状态: $DP_STATUS（未抓到物理网卡时保持管理模式）"
    sleep 2
done

# ─── 最终状态 ────────────────────────────────────────────────────────

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} ✓ 系统启动完成${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""

# 获取 IP
HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")

echo "  管理界面:     http://${HOST_IP}:8000/"
echo ""
echo "  6 个步骤的初始化向导:"
echo "    1. 创建管理员"
echo "    2. 选择部署模式（旁路审计/透明网桥/路由网关）"
echo "    3. 配置网卡"
echo "    4. 确认数据库连接"
echo "    5. 上传特征库 .bin 文件"
echo "    6. 完成初始化"
echo ""
echo "  容器状态:"
docker compose ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null || true
echo ""
echo "  查看日志:   docker compose logs -f"
echo "  停止系统:   docker compose down"
echo "  重置数据:   docker compose down -v"
echo ""
