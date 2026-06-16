#!/bin/bash
# Sentinel Gateway — 环境依赖一键安装脚本
# ============================================
# 自动检测 OS 并安装 Docker / Docker Compose / 系统工具
# 支持 Ubuntu/Debian/CentOS/RHEL
#
# 用法:
#   curl -fsSL https://raw.githubusercontent.com/.../setup_env.sh | sudo bash
#   或
#   sudo bash deploy/scripts/setup_env.sh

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

# ─── 检查是否以 root 运行 ────────────────────────────────────────────

if [ "$(id -u)" -ne 0 ]; then
    log_error "请以 root 身份运行 (sudo bash $0)"
    exit 1
fi

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} Sentinel Gateway — 环境依赖安装脚本    ${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""

# ─── 检测 OS ─────────────────────────────────────────────────────────

OS=""
OS_VERSION=""
PKG_MANAGER=""

if [ -f /etc/os-release ]; then
    . /etc/os-release
    OS=$ID
    OS_VERSION=$VERSION_ID
elif [ -f /etc/redhat-release ]; then
    OS="rhel"
else
    log_error "不支持的 Linux 发行版"
    exit 1
fi

case "$OS" in
    ubuntu|debian)
        PKG_MANAGER="apt"
        ;;
    centos|rhel|rocky|almalinux)
        PKG_MANAGER="yum"
        ;;
    *)
        log_error "不支持的 Linux 发行版: $OS"
        exit 1
        ;;
esac

log_ok "OS: $OS $OS_VERSION"
log_ok "包管理器: $PKG_MANAGER"

# ─── 检查内核版本 ─────────────────────────────────────────────────────

KERNEL_MAJOR=$(uname -r | cut -d. -f1)
KERNEL_MINOR=$(uname -r | cut -d. -f2)
log_info "内核版本: $(uname -r)"

if [ "$KERNEL_MAJOR" -lt 5 ] || { [ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -lt 4 ]; }; then
    log_warn "内核版本低于 5.4，AF_XDP/eBPF 不可用，将自动降级到 AF_PACKET 模式"
else
    log_ok "内核支持 AF_XDP/eBPF"
fi

# ─── 检查文件系统是否可写 ───────────────────────────────────────────

if touch /tmp/.write-test 2>/dev/null; then
    rm -f /tmp/.write-test
    FS_READONLY=false
else
    FS_READONLY=true
    log_warn "检测到只读文件系统 — 跳过 apt 安装步骤"
    log_warn "请在可写环境中运行此脚本，或手动安装依赖: docker, docker-compose, openssl"
fi

# ─── 安装系统依赖 ─────────────────────────────────────────────────────

if [ "$FS_READONLY" = false ]; then
    log_info "更新软件包索引..."
    case "$PKG_MANAGER" in
        apt)
            apt-get update -qq 2>/dev/null || log_warn "apt update 失败，跳过"
            NEEDED="ca-certificates curl gnupg lsb-release openssl"
            ;;
        yum)
            NEEDED="curl ca-certificates openssl yum-utils"
            ;;
    esac

    log_info "安装系统工具: $NEEDED"
    $PKG_MANAGER install -y -qq $NEEDED 2>/dev/null || log_warn "软件包安装失败，请手动安装: $NEEDED"
    log_ok "系统工具安装完成"
fi

# ─── 安装 Docker Engine ──────────────────────────────────────────────

install_docker() {
    if [ "$FS_READONLY" = true ]; then
        log_error "只读文件系统无法安装 Docker。请手动安装 Docker 后重试"
        exit 1
    fi

    log_info "Docker 未安装，开始安装..."

    case "$PKG_MANAGER" in
        apt)
            # 添加 Docker 官方 GPG 密钥和仓库
            install -m 0755 -d /etc/apt/keyrings
            curl -fsSL https://download.docker.com/linux/$OS/gpg | \
                gpg --dearmor -o /etc/apt/keyrings/docker.gpg 2>/dev/null
            echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/$OS $(lsb_release -cs) stable" \
                > /etc/apt/sources.list.d/docker.list
            apt-get update -qq
            apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
            ;;
        yum)
            yum-config-manager --add-repo https://download.docker.com/linux/$OS/docker-ce.repo
            yum install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
            systemctl enable docker
            systemctl start docker
            ;;
    esac

    log_ok "Docker 安装完成"
}

if ! command -v docker &>/dev/null; then
    install_docker
else
    log_ok "Docker 已安装: $(docker --version 2>/dev/null || true)"
fi

# ─── 检查 Docker Compose ─────────────────────────────────────────────

if ! docker compose version &>/dev/null 2>&1; then
    log_warn "Docker Compose 插件未安装，尝试安装..."
    case "$PKG_MANAGER" in
        apt)
            apt-get install -y -qq docker-compose-plugin
            ;;
        yum)
            yum install -y docker-compose-plugin
            ;;
    esac
fi

if docker compose version &>/dev/null 2>&1; then
    log_ok "Docker Compose 可用: $(docker compose version)"
else
    log_error "Docker Compose 安装失败，请手动安装"
    exit 1
fi

# ─── 启动 Docker 服务 ────────────────────────────────────────────────

if ! systemctl is-active --quiet docker 2>/dev/null; then
    log_info "启动 Docker 服务..."
    systemctl enable docker
    systemctl start docker
    log_ok "Docker 服务已启动"
else
    log_ok "Docker 服务运行中"
fi

# ─── 可选：配置带大页内存（DPDK 性能优化）───────────────────────────

if [ "$FS_READONLY" = false ] && [ -d /sys/devices/system/node/node0/hugepages ]; then
    log_info "配置 2MB 大页内存 (2048 页，共 4MB)..."
    echo 2048 > /sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages 2>/dev/null || log_warn "大页配置失败（需 root 权限，可跳过）"
    grep -q "vm.nr_hugepages" /etc/sysctl.conf 2>/dev/null || \
        echo "vm.nr_hugepages=2048" >> /etc/sysctl.conf 2>/dev/null || true
    log_ok "大页内存已配置"
fi

# ─── 将当前用户加入 docker 组 ────────────────────────────────────────

SUDO_USER="${SUDO_USER:-$(logname 2>/dev/null || echo '')}"
if [ -n "$SUDO_USER" ] && [ "$SUDO_USER" != "root" ]; then
    usermod -aG docker "$SUDO_USER" 2>/dev/null || true
    log_info "用户 $SUDO_USER 已加入 docker 组（可能需要重新登录生效）"
fi

# ─── 输出结果 ────────────────────────────────────────────────────────

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} ✓ 环境依赖就绪${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo "  Docker:        $(docker --version 2>/dev/null || echo 'ok')"
echo "  Compose:       $(docker compose version 2>/dev/null || echo 'ok')"
echo "  内核:          $(uname -r)"
echo ""
echo "  启动系统:      bash deploy/scripts/start.sh"
echo "  或:            cd /path/to/sentinel-gateway && docker compose up -d --build"
echo ""
