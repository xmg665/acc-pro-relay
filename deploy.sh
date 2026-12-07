#!/usr/bin/env bash
set -euo pipefail

# acc-pro-relay Linux 一键安装 / 升级 / 卸载脚本（专为中国中转服务器优化）
# 支持：
#   1) 公开或私有 GitHub Release 下载（支持 --mirror 国内加速镜像、--token 私有库 Token）
#   2) 本地上传二进制直接安装（--local /path/to/acc-pro-relay-linux-amd64）
#   3) systemd 托管 + 1048576 文件描述符上限 + 可选 TCP BBR 检查

REPO="${REPO:-xmg665/acc-pro-relay}"
TAG="${TAG:-latest}"
INSTALL_DIR="/opt/acc-pro-relay"
BIN_PATH="${INSTALL_DIR}/acc-pro-relay"
ENV_FILE="${INSTALL_DIR}/relay.env"
SERVICE_NAME="acc-pro-relay"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

ADMIN_ADDR="${RELAY_ADMIN_ADDR:-:19090}"
HTTP_ADDR="${RELAY_HTTP_ADDR:-:80}"
HTTPS_ADDR="${RELAY_HTTPS_ADDR:-:443}"
ADMIN_USER="${RELAY_ADMIN_USER:-admin}"
ADMIN_PASSWORD="${RELAY_ADMIN_PASSWORD:-}"
ADMIN_PATH="${RELAY_ADMIN_PATH:-}"
MIRROR=""
TOKEN="${GITHUB_TOKEN:-}"
LOCAL_BIN=""
ACTION="install"

usage() {
  cat <<EOF
acc-pro-relay 一键部署脚本

用法:
  sudo bash deploy.sh [选项]

选项:
  --install                  安装或升级服务（默认）
  --uninstall                卸载服务（保留 /opt/acc-pro-relay/data 数据）
  --purge                    彻底卸载并删除所有数据
  --status                   查看运行状态与最近日志
  --local <path>             从本地二进制安装（适合上传后离线部署）
  --mirror <prefix>          GitHub 下载镜像前缀（如 https://gh-proxy.com/）
  --token <ghp_...>          私有仓库 GitHub PAT，用于通过 API 拉取 Release
  --repo <owner/repo>        指定 GitHub 仓库（默认: ${REPO}）
  --tag <tag>                指定 Release 标签（默认: latest）
  --admin-addr <:port>       管理面板监听地址（默认: :19090）
  --http-addr <:port>        HTTP 反代监听地址（默认: :80，留空禁用）
  --https-addr <:port>       HTTPS 反代监听地址（默认: :443，留空禁用）
  --admin-user <user>        首次初始化管理员账号（默认: admin）
  --admin-pass <pass>        首次初始化管理员密码（不填则自动随机生成）
  --admin-path </secret>     可选后台隐藏路径前缀（如 /my-relay）
  -h, --help                 显示此帮助

示例:
  # 1. 本地已上传二进制（最适合国内机器 + 私有仓库）
  sudo bash deploy.sh --local ./acc-pro-relay-linux-amd64

  # 2. 私有仓库直接通过 GitHub API 拉取
  sudo bash deploy.sh --token ghp_xxx --http-addr :80 --https-addr :443

  # 3. 公开仓库使用国内加速镜像
  sudo bash deploy.sh --mirror https://gh-proxy.com/
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install) ACTION="install"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    --purge) ACTION="purge"; shift ;;
    --status) ACTION="status"; shift ;;
    --local) LOCAL_BIN="$2"; shift 2 ;;
    --mirror) MIRROR="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --admin-addr) ADMIN_ADDR="$2"; shift 2 ;;
    --http-addr) HTTP_ADDR="$2"; shift 2 ;;
    --https-addr) HTTPS_ADDR="$2"; shift 2 ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --admin-pass) ADMIN_PASSWORD="$2"; shift 2 ;;
    --admin-path) ADMIN_PATH="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1"; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此脚本"
  exit 1
fi

if [[ "${ACTION}" == "status" ]]; then
  systemctl status "${SERVICE_NAME}" --no-pager || true
  echo "--- 最近 30 行日志 ---"
  journalctl -u "${SERVICE_NAME}" -n 30 --no-pager || true
  exit 0
fi

if [[ "${ACTION}" == "uninstall" || "${ACTION}" == "purge" ]]; then
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${SERVICE_FILE}"
  systemctl daemon-reload
  rm -f "${BIN_PATH}"
  if [[ "${ACTION}" == "purge" ]]; then
    rm -rf "${INSTALL_DIR}"
    echo "已彻底卸载 acc-pro-relay 并删除 ${INSTALL_DIR}"
  else
    echo "已卸载服务，数据库与配置保留在 ${INSTALL_DIR}"
  fi
  exit 0
fi

detect_arch() {
  local m
  m="$(uname -m)"
  case "${m}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) echo "不支持的架构: ${m}" >&2; exit 1 ;;
  esac
}

ARCH="$(detect_arch)"
ASSET_NAME="acc-pro-relay-linux-${ARCH}"
TMP_BIN="$(mktemp /tmp/acc-pro-relay.XXXXXX)"
trap 'rm -f "${TMP_BIN}"' EXIT

mkdir -p "${INSTALL_DIR}/data"

if [[ -n "${LOCAL_BIN}" ]]; then
  if [[ ! -f "${LOCAL_BIN}" ]]; then
    echo "找不到本地文件: ${LOCAL_BIN}"
    exit 1
  fi
  echo "[1/4] 使用本地二进制: ${LOCAL_BIN}"
  cp "${LOCAL_BIN}" "${TMP_BIN}"
elif [[ -n "${TOKEN}" ]]; then
  echo "[1/4] 通过 GitHub API 下载私有 Release 资产 (${REPO}@${TAG}: ${ASSET_NAME})..."
  API_URL="https://api.github.com/repos/${REPO}/releases/tags/${TAG}"
  if [[ "${TAG}" == "latest" ]]; then
    API_URL="https://api.github.com/repos/${REPO}/releases/tags/latest"
  fi
  RELEASE_JSON="$(curl -fsSL -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/vnd.github+json" "${API_URL}")"
  ASSET_ID="$(printf '%s' "${RELEASE_JSON}" | tr ',' '\n' | grep -B 4 "\"name\"[[:space:]]*:[[:space:]]*\"${ASSET_NAME}\"" | grep '"id"' | head -n 1 | grep -oE '[0-9]+')"
  if [[ -z "${ASSET_ID}" ]]; then
    echo "未在 Release ${TAG} 中找到资产 ${ASSET_NAME}"
    exit 1
  fi
  curl -fSL -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/octet-stream" \
    "https://api.github.com/repos/${REPO}/releases/assets/${ASSET_ID}" -o "${TMP_BIN}"
else
  DL_URL="https://github.com/${REPO}/releases/download/${TAG}/${ASSET_NAME}"
  if [[ -n "${MIRROR}" ]]; then
    MIRROR="${MIRROR%/}/"
    DL_URL="${MIRROR}${DL_URL}"
  fi
  echo "[1/4] 正在下载 ${DL_URL} ..."
  curl -fSL --retry 3 --connect-timeout 15 "${DL_URL}" -o "${TMP_BIN}"
fi

chmod +x "${TMP_BIN}"

echo "[2/4] 安装二进制与环境配置..."
IS_UPGRADE=0
if [[ -f "${ENV_FILE}" ]]; then
  IS_UPGRADE=1
  echo "检测到已有配置文件 ${ENV_FILE}，将保留原配置执行平滑升级。"
else
  if [[ -z "${ADMIN_PASSWORD}" ]]; then
    ADMIN_PASSWORD="$(tr -dc 'A-Za-z0-9@#%+' </dev/urandom | head -c 14 || echo 'Relay@2026!')"
  fi
  cat > "${ENV_FILE}" <<EOF
RELAY_DB_PATH=${INSTALL_DIR}/data/relay.db
RELAY_ADMIN_ADDR=${ADMIN_ADDR}
RELAY_HTTP_ADDR=${HTTP_ADDR}
RELAY_HTTPS_ADDR=${HTTPS_ADDR}
RELAY_ADMIN_USER=${ADMIN_USER}
RELAY_ADMIN_PASSWORD=${ADMIN_PASSWORD}
RELAY_ADMIN_PATH=${ADMIN_PATH}
EOF
  chmod 600 "${ENV_FILE}"
fi

systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
install -m 0755 "${TMP_BIN}" "${BIN_PATH}"

echo "[3/4] 写入 systemd 服务（LimitNOFILE=1048576）..."
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=acc-pro-relay Online Reverse Proxy & Edge Acceleration Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=2
LimitNOFILE=1048576
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo "[4/4] 检查内核拥塞控制与运行状态..."
BBR_CUR="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
sleep 1
if systemctl is-active --quiet "${SERVICE_NAME}"; then
  echo "==========================================================="
  echo "  acc-pro-relay 已启动成功！"
  echo "  版本:     $("${BIN_PATH}" -version 2>/dev/null || echo installed)"
  echo "  管理面板: http://<你的服务器IP>${ADMIN_ADDR}${ADMIN_PATH}"
  echo "  HTTP反代: ${HTTP_ADDR:-未启用} | HTTPS反代: ${HTTPS_ADDR:-未启用}"
  if [[ "${IS_UPGRADE}" -eq 0 ]]; then
    echo "  初始账号: ${ADMIN_USER}"
    echo "  初始密码: ${ADMIN_PASSWORD}"
    echo "  (请登录后立即在「全局设置」修改密码，并放行防火墙端口)"
  else
    echo "  配置文件: ${ENV_FILE}（沿用既有账号密码）"
  fi
  echo "  当前 TCP 拥塞算法: ${BBR_CUR}"
  if [[ "${BBR_CUR}" != "bbr" ]]; then
    echo "  [优化建议] 中国中转建议开启 BBR 提速海外回源:"
    echo "    echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf"
    echo "    echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf"
    echo "    sysctl -p"
  fi
  echo "  查看日志: journalctl -u ${SERVICE_NAME} -f"
  echo "==========================================================="
else
  echo "服务启动失败，最近日志如下："
  journalctl -u "${SERVICE_NAME}" -n 40 --no-pager || true
  exit 1
fi
