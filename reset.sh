#!/usr/bin/env bash
#===========================================================================
# Sentinel Gateway — 一键清空重置脚本
# 用法:
#   ./reset.sh --force              # 标准重置（保留 Docker 层缓存）
#   ./reset.sh --force --no-cache   # 强制无缓存重建所有镜像
#
# 作用:
#   1. 停止所有容器，删除容器+数据卷+网络
#   2. 重新构建所有镜像（含最新代码 + FlowMiner GNN VPN 检测模块）
#   3. 启动所有服务
#   4. 提示用户打开 Web 界面完成 setup 初始化
#===========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
step()  { echo -e "\n${CYAN}═══ $* ═══${NC}"; }

# ─── Docker 配置（必须可写）───────────────────────────────────────
export DOCKER_CONFIG="${DOCKER_CONFIG:-/tmp/.docker-config}"
mkdir -p "$DOCKER_CONFIG"

# ─── 解析参数 ──────────────────────────────────────────────────────

FORCE=false
NO_CACHE=false
for arg in "$@"; do
    case "$arg" in
        --force)    FORCE=true ;;
        --no-cache) NO_CACHE=true ;;
    esac
done

# ─── 确认 ──────────────────────────────────────────────────────────

echo ""
echo "══════════════════════════════════════════════════════"
echo "  Sentinel Gateway — 一键清空重置"
echo "══════════════════════════════════════════════════════"
echo ""
echo "  ⚠️  将删除所有容器、数据卷和数据！"
echo "  重置后请打开 Web 界面完成 setup。"
echo ""
if [ "$NO_CACHE" = true ]; then
    echo -e "  ${YELLOW}🔨 模式: 强制无缓存重建（最彻底，比标准模式慢 3-5 分钟）${NC}"
else
    echo -e "  ${GREEN}🔧 模式: 标准重建（使用 Docker 层缓存，较快）${NC}"
    echo -e "  ${YELLOW}   如果代码有变动但没生效，请加 --no-cache${NC}"
fi
echo ""

if [ "$FORCE" != true ]; then
    read -r -p "确认执行? (yes/no): " confirm
    if [ "$confirm" != "yes" ]; then
        echo "已取消"
        exit 0
    fi
fi

# ─── 1. 清理 ───────────────────────────────────────────────────────

step "1/4: 停止并清理所有容器、数据卷"

# 使用项目根目录的 docker-compose.yml
docker compose down -v --remove-orphans 2>/dev/null || true

# 清理残留容器
REMAINING=$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E 'sentinel|ac_' || true)
if [ -n "$REMAINING" ]; then
    echo "  清理残留容器: $REMAINING"
    echo "$REMAINING" | xargs -r docker rm -f 2>/dev/null || true
fi

# 清理残留数据卷
REMAINING_VOLS=$(docker volume ls --format '{{.Name}}' 2>/dev/null | grep ac_ || true)
if [ -n "$REMAINING_VOLS" ]; then
    echo "  清理残留数据卷: $REMAINING_VOLS"
    echo "$REMAINING_VOLS" | xargs -r docker volume rm 2>/dev/null || true
fi

# 清理构建缓存（无缓存模式）
if [ "$NO_CACHE" = true ]; then
    info "清理 Docker 构建缓存..."
    docker builder prune -f 2>/dev/null || true
fi

# 清理悬空镜像
docker image prune -f 2>/dev/null || true

info "清理完成"

# ─── 2. 重新构建前端静态文件（确保管理端 static/ 目录是最新的）────

step "2/4: 构建前端静态产物 + Docker 镜像"

info "重新编译前端 → management/static/"
cd "$SCRIPT_DIR/frontend"
npm run build 2>&1 | grep -E 'error|✓ built' || true
cd "$SCRIPT_DIR"

# ─── 3. 构建 Docker 镜像（智能缓存策略）─────────────────────────
#
#   management-api:  总有 --no-cache（含 VPN 新 pip 依赖，层必须重建）
#   frontend:        正常构建（npm 依赖层缓存，源码层自动失效）
#   dataplane:       正常构建（apk/go mod 层缓存，Go 源码层自动失效）

info "构建 management-api 镜像（强制无缓存）..."
docker compose build --no-cache management-api 2>&1 | tail -3

info "构建 frontend 镜像..."
docker compose build frontend 2>&1 | tail -3

info "构建 dataplane 镜像..."
docker compose build dataplane 2>&1 | tail -3

info "所有镜像构建完成"

# ─── 4. 启动 ────────────────────────────────────────────────────────

step "3/4: 启动所有服务"

docker compose up -d 2>&1

# 等待就绪
info "等待服务就绪..."
for i in $(seq 1 60); do
    PG=$(docker inspect sentinel-postgresql --format '{{.State.Health.Status}}' 2>/dev/null || echo "")
    CH=$(docker inspect sentinel-clickhouse  --format '{{.State.Health.Status}}' 2>/dev/null || echo "")
    RD=$(docker inspect sentinel-redis      --format '{{.State.Health.Status}}' 2>/dev/null || echo "")
    if [ "$PG" = "healthy" ] && [ "$CH" = "healthy" ] && [ "$RD" = "healthy" ]; then
        info "基础设施就绪 (PG/CH/Redis)"
        break
    fi
    sleep 2
done

# 等 Management API
for i in $(seq 1 30); do
    if curl -s http://localhost:8000/api/system/health 2>/dev/null | grep -q "ok"; then
        info "Management API 就绪"
        break
    fi
    sleep 2
done

# 等 Frontend
for i in $(seq 1 20); do
    if curl -s http://localhost/ 2>/dev/null | grep -q "Sentinel"; then
        info "Frontend 就绪"
        break
    fi
    sleep 2
done

info "所有服务已启动"

# ─── 5. 验证 ────────────────────────────────────────────────────────

step "4/4: 验证"

echo ""
echo "--- 服务状态 ---"
docker ps --format '  {{.Names}}  {{.Status}}' | grep sentinel || true

echo ""
echo "--- Setup 状态 ---"
curl -s http://localhost:8000/api/setup/status 2>/dev/null || echo "  (waiting...)"

echo ""
echo "--- Dataplane (tail 5) ---"
docker logs sentinel-dataplane --tail 5 2>&1 | while IFS= read -r line; do
    echo "  $line"
done

echo ""
echo "--- Frontend (tail 3) ---"
docker logs sentinel-frontend --tail 3 2>&1 | while IFS= read -r line; do
    echo "  $line"
done

# ─── 提示 ──────────────────────────────────────────────────────────

echo ""
echo "══════════════════════════════════════════════════════"
echo -e "  ${GREEN}✅ 系统已重置并启动${NC}"
echo "══════════════════════════════════════════════════════"
echo ""
echo "  👉 请打开浏览器访问:  http://localhost"
echo "  👉 在 Web 界面上完成 setup 初始化"
echo "     （创建管理员、配置网卡、特征库等）"
echo ""
echo "  用法:"
echo "    ./reset.sh --force              标准重置"
echo "    ./reset.sh --force --no-cache   强制无缓存重建"
echo ""
echo "  查看日志: docker compose logs -f"
echo "──────────────────────────────────────────────────────"
