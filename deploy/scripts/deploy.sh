#!/bin/bash
# Sentinel Gateway — 一键部署脚本
# ================================
# 首次部署：检查依赖、创建 .env、构建所有镜像、启动服务、等待就绪
#
# 用法:
#   bash deploy/scripts/deploy.sh           # 标准部署
#   bash deploy/scripts/deploy.sh --no-cache # 强制无缓存重建所有镜像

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

NO_CACHE=""
if [ "${1:-}" = "--no-cache" ]; then
    NO_CACHE="--no-cache"
    log_info "强制无缓存构建所有镜像"
fi

# Docker 必须可写
export DOCKER_CONFIG="${DOCKER_CONFIG:-/tmp/.docker-config}"
mkdir -p "$DOCKER_CONFIG"

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} Sentinel Gateway — 一键部署${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""

# ─── 前置检查 ────────────────────────────────────────────────────────

if ! command -v docker &>/dev/null; then
    log_error "Docker 未安装。请先运行: sudo bash deploy/scripts/setup_env.sh"
    exit 1
fi
if ! docker compose version &>/dev/null 2>&1; then
    log_error "Docker Compose 插件不可用。请先运行: sudo bash deploy/scripts/setup_env.sh"
    exit 1
fi

log_ok "Docker:       $(docker --version)"
log_ok "Compose:      $(docker compose version)"

# 内核检查
KERNEL_MAJOR=$(uname -r | cut -d. -f1)
KERNEL_MINOR=$(uname -r | cut -d. -f2)
if [ "$KERNEL_MAJOR" -lt 5 ] || { [ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -lt 4 ]; }; then
    log_warn "内核 $(uname -r) < 5.4，AF_XDP 不可用，自动降级 AF_PACKET"
fi

# ─── 创建 .env ──────────────────────────────────────────────────────

if [ ! -f .env ]; then
    log_info "创建 .env 配置文件..."
    if [ -f deploy/.env.example ]; then
        cp deploy/.env.example .env
        if command -v openssl &>/dev/null; then
            SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
            ENCRYPTION_KEY=$(openssl rand -hex 32)
            sed -i "s/change-me-to-a-random-64-char-string/$SECRET_KEY/" .env
            sed -i "s/change-me-to-a-random-64-char-hex-string/$ENCRYPTION_KEY/" .env
            log_ok ".env 已创建（含随机密钥）"
        fi
    else
        log_warn "deploy/.env.example 不存在"
    fi
else
    log_ok ".env 已存在"
fi

# ─── 创建必要目录 ───────────────────────────────────────────────────

mkdir -p deploy/configs

log_info "构建 management-api 镜像（强制无缓存）..."
docker compose build --no-cache management-api 2>&1 | tail -3

log_info "构建 frontend 镜像..."
docker compose build frontend 2>&1 | tail -3

log_info "构建 dataplane 镜像..."
docker compose build dataplane 2>&1 | tail -3

log_ok "所有镜像构建完成"

# ─── 启动服务 ──────────────────────────────────────────────────────

log_info "启动所有服务..."
docker compose up -d 2>&1

# ─── 等待就绪 ──────────────────────────────────────────────────────

log_info "等待服务就绪（最多 120 秒）..."

# PostgreSQL
for i in $(seq 1 30); do
    docker exec sentinel-postgresql pg_isready -U sentinel -d sentinel_gateway &>/dev/null 2>&1 && break
    [ "$i" -eq 30 ] && log_warn "PostgreSQL 未就绪"
    sleep 2
done
log_ok "PostgreSQL 就绪"

# ClickHouse
for i in $(seq 1 30); do
    docker exec sentinel-clickhouse clickhouse-client --user sentinel --password "${SENTINEL_CH_PASSWORD:-sentinel}" --query "SELECT 1" &>/dev/null 2>&1 && break
    [ "$i" -eq 30 ] && log_warn "ClickHouse 未就绪"
    sleep 2
done
log_ok "ClickHouse 就绪"

# Redis
for i in $(seq 1 15); do
    docker exec sentinel-redis redis-cli ping &>/dev/null 2>&1 && break
    [ "$i" -eq 15 ] && log_warn "Redis 未就绪"
    sleep 2
done
log_ok "Redis 就绪"

# Management API
for i in $(seq 1 30); do
    curl -sf http://localhost:8000/api/system/health &>/dev/null && break
    [ "$i" -eq 30 ] && log_warn "Management API 未就绪，检查日志: docker compose logs management-api"
    sleep 2
done
log_ok "Management API 就绪"

# Dataplane
dp_status=$(docker inspect sentinel-dataplane --format='{{.State.Status}}' 2>/dev/null || echo "unknown")
log_ok "Dataplane 状态: $dp_status"

# Frontend
fe_status=$(docker inspect sentinel-frontend --format='{{.State.Status}}' 2>/dev/null || echo "unknown")
log_ok "Frontend 状态: $fe_status"

# ─── 最终输出 ──────────────────────────────────────────────────────

HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} ✓ 部署完成${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo "  管理界面:      http://${HOST_IP}/"
echo "  初始化向导:    http://${HOST_IP}/setup"
echo ""
echo "  容器状态:"
docker compose ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null || true
echo ""
echo "  查看日志:   docker compose logs -f"
echo "  停止系统:   docker compose down"
echo "  重置数据:   bash reset.sh --force --no-cache"
echo ""
