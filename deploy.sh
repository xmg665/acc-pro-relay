#!/usr/bin/env bash
set -euo pipefail

# acc-pro-relay 国内服务器一键安装 / 升级 / 自启管理 / 卸载脚本
# 专为无法直连 GitHub 的中国中转机设计：
#   - 自动检测当前目录上传的 acc-pro-relay-linux-amd64 / arm64 二进制，零外网依赖离线安装/升级
#   - 无参数运行时提供中文交互菜单（安装/更新、启停重启、开机自启开关、状态日志、卸载）
#   - 也完全兼容命令行参数自动化执行（--local / --http-addr / --uninstall / --purge 等）

REPO="${REPO:-xmg665/acc-pro-relay}"
TAG="${TAG:-latest}"
INSTALL_DIR="/opt/acc-pro-relay"
BIN_PATH="${INSTALL_DIR}/acc-pro-relay"
ENV_FILE="${INSTALL_DIR}/relay.env"
SERVICE_NAME="acc-pro-relay"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

ADMIN_ADDR="${RELAY_ADMIN_ADDR:-:19090}"
HTTP_ADDR="${RELAY_HTTP_ADDR:-:20880}"
HTTPS_ADDR="${RELAY_HTTPS_ADDR:-}"
ADMIN_USER="${RELAY_ADMIN_USER:-admin}"
ADMIN_PASSWORD="${RELAY_ADMIN_PASSWORD:-}"
ADMIN_PATH="${RELAY_ADMIN_PATH:-}"
MIRROR=""
TOKEN="${GITHUB_TOKEN:-}"
LOCAL_BIN=""
ACTION=""

usage() {
  cat <<EOF
acc-pro-relay 中国中转机部署与运维脚本（支持纯离线上传安装）

用法:
  sudo bash deploy.sh               # 无参数：进入中文交互管理菜单
  sudo bash deploy.sh [选项]        # 命令行一键执行

常用选项:
  --install                  安装或平滑升级服务
  --local <path>             指定本地上传的二进制（不填也会自动检测当前目录文件）
  --start / --stop / --restart   启动 / 停止 / 重启服务
  --enable-autostart         开启开机自启 (systemd enable)
  --disable-autostart        关闭开机自启 (systemd disable)
  --status                   查看服务状态、开机自启状态与最近日志
  --uninstall                卸载服务（保留 /opt/acc-pro-relay/data 数据）
  --purge                    彻底卸载并删除全部数据
  --admin-addr <:port>       管理面板端口（默认: :19090）
  --http-addr <:port>        HTTP 反代端口（默认: :20880，支持 :80，留空禁用）
  --https-addr <:port>       HTTPS 反代端口（默认留空禁用，需要域名证书时填 :443）
  --admin-user <user>        首次初始化管理员账号（默认: admin）
  --admin-pass <pass>        首次初始化管理员密码（不填则随机生成）
  --admin-path </secret>     可选后台隐藏路径前缀
  --mirror <prefix>          可选 GitHub 镜像前缀
  --token <ghp_...>          可选私有库 Token
  -h, --help                 显示此帮助

国内机最简离线安装示例（把 deploy.sh 和 acc-pro-relay-linux-amd64 上传到同目录）:
  chmod +x deploy.sh
  sudo bash deploy.sh --local ./acc-pro-relay-linux-amd64 --admin-addr :19090 --http-addr :20880 --https-addr ""
EOF
}

ORIG_ARGC=$#

while [[ $# -gt 0 ]]; do
  case "$1" in
    --menu) ACTION="menu"; shift ;;
    --install) ACTION="install"; shift ;;
    --start) ACTION="start"; shift ;;
    --stop) ACTION="stop"; shift ;;
    --restart) ACTION="restart"; shift ;;
    --enable-autostart) ACTION="enable"; shift ;;
    --disable-autostart) ACTION="disable"; shift ;;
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

auto_find_local_bin() {
  if [[ -n "${LOCAL_BIN}" ]]; then
    return
  fi
  for cand in "./${ASSET_NAME}" "./acc-pro-relay" "/root/${ASSET_NAME}"; do
    if [[ -f "${cand}" ]]; then
      LOCAL_BIN="${cand}"
      echo "已自动检测到本地上传的二进制文件: ${LOCAL_BIN}"
      return
    fi
  done
}

do_status() {
  echo "=== 服务状态 ==="
  systemctl is-active "${SERVICE_NAME}" 2>/dev/null || echo "inactive"
  echo -n "开机自启: "
  systemctl is-enabled "${SERVICE_NAME}" 2>/dev/null || echo "disabled"
  if [[ -x "${BIN_PATH}" ]]; then
    echo -n "当前版本: "
    "${BIN_PATH}" -version 2>/dev/null || echo "unknown"
  fi
  systemctl status "${SERVICE_NAME}" --no-pager || true
  echo "--- 最近 25 行日志 ---"
  journalctl -u "${SERVICE_NAME}" -n 25 --no-pager || true
}

do_uninstall() {
  local purge="$1"
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${SERVICE_FILE}"
  systemctl daemon-reload
  rm -f "${BIN_PATH}" "${BIN_PATH}.bak"
  if [[ "${purge}" == "1" ]]; then
    rm -rf "${INSTALL_DIR}"
    echo "✅ 已彻底卸载 acc-pro-relay 并删除 ${INSTALL_DIR} 全部数据"
  else
    echo "✅ 已卸载服务并取消开机自启，数据库与配置保留在 ${INSTALL_DIR}"
  fi
}

do_install() {
  auto_find_local_bin
  mkdir -p "${INSTALL_DIR}/data"
  local tmp_bin
  # Place temp file under INSTALL_DIR instead of /tmp to avoid /tmp noexec mount issues
  tmp_bin="$(mktemp "${INSTALL_DIR}/.acc-pro-relay.XXXXXX")"
  trap 'rm -f "${tmp_bin}"' RETURN

  if [[ -n "${LOCAL_BIN}" ]]; then
    if [[ ! -f "${LOCAL_BIN}" ]]; then
      echo "找不到本地文件: ${LOCAL_BIN}"
      exit 1
    fi
    echo "[1/4] 使用本地上传二进制安装（离线零外网依赖）: ${LOCAL_BIN}"
    cp "${LOCAL_BIN}" "${tmp_bin}"
  elif [[ -n "${TOKEN}" ]]; then
    echo "[1/4] 通过 GitHub API 下载私有 Release (${REPO}@${TAG}: ${ASSET_NAME})..."
    local api_url release_json asset_id
    api_url="https://api.github.com/repos/${REPO}/releases/tags/${TAG}"
    release_json="$(curl -fsSL -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/vnd.github+json" "${api_url}")"
    asset_id="$(printf '%s' "${release_json}" | tr ',' '\n' | grep -B 4 "\"name\"[[:space:]]*:[[:space:]]*\"${ASSET_NAME}\"" | grep '"id"' | head -n 1 | grep -oE '[0-9]+')"
    if [[ -z "${asset_id}" ]]; then
      echo "未在 Release ${TAG} 中找到资产 ${ASSET_NAME}"
      exit 1
    fi
    curl -fSL -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/octet-stream" \
      "https://api.github.com/repos/${REPO}/releases/assets/${asset_id}" -o "${tmp_bin}"
  else
    echo "当前目录未找到 ${ASSET_NAME}，尝试从 GitHub 下载（国内机建议直接上传 ${ASSET_NAME} 到同目录后运行）..."
    local dl_url="https://github.com/${REPO}/releases/download/${TAG}/${ASSET_NAME}"
    if [[ -n "${MIRROR}" ]]; then
      MIRROR="${MIRROR%/}/"
      dl_url="${MIRROR}${dl_url}"
    fi
    curl -fSL --retry 3 --connect-timeout 15 "${dl_url}" -o "${tmp_bin}"
  fi

  chmod +x "${tmp_bin}"
  local ver_out=""
  if ! ver_out="$("${tmp_bin}" -version 2>&1)"; then
    echo "❌ 二进制自检失败！详情如下："
    echo "   报错输出: ${ver_out}"
    echo "   文件大小: $(ls -lh "${tmp_bin}" | awk '{print $5}')  SHA256: $(sha256sum "${tmp_bin}" | awk '{print $1}')"
    echo "   文件类型: $(file "${tmp_bin}" 2>/dev/null || head -c 16 "${tmp_bin}" | od -tx1 -An)"
    echo "   提示: 请确认上传已 100% 完成（linux-amd64 完整大小约 12.2 MB），且架构与当前机器 (${ARCH}) 匹配。"
    exit 1
  fi
  echo "   自检通过: ${ver_out}"

  echo "[2/4] 安装二进制与环境配置..."
  local is_upgrade=0
  if [[ -f "${ENV_FILE}" ]]; then
    is_upgrade=1
    echo "检测到已有配置文件 ${ENV_FILE}，保留原配置执行平滑升级。"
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

  if [[ -f "${BIN_PATH}" ]]; then
    cp "${BIN_PATH}" "${BIN_PATH}.bak" || true
  fi
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  install -m 0755 "${tmp_bin}" "${BIN_PATH}"

  echo "[3/4] 写入 systemd 服务（LimitNOFILE=1048576 + 开机自启）..."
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

  echo "[4/4] 检查运行状态..."
  local bbr_cur
  bbr_cur="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    echo "==========================================================="
    echo "  ✅ acc-pro-relay 已启动成功（已开启开机自启）！"
    echo "  版本:     $("${BIN_PATH}" -version 2>/dev/null || echo installed)"
    echo "  管理面板: http://<你的服务器IP>${ADMIN_ADDR}${ADMIN_PATH}"
    echo "  HTTP反代: ${HTTP_ADDR:-未启用} | HTTPS反代: ${HTTPS_ADDR:-未启用}"
    if [[ "${is_upgrade}" -eq 0 ]]; then
      echo "  初始账号: ${ADMIN_USER}"
      echo "  初始密码: ${ADMIN_PASSWORD}"
      echo "  (后续升级直接在网页「⚙️ 设置」上传新二进制即可一键热更！)"
    else
      echo "  配置文件: ${ENV_FILE}（沿用既有账号密码与端口）"
    fi
    echo "  当前 TCP 拥塞算法: ${bbr_cur}"
    if [[ "${bbr_cur}" != "bbr" ]]; then
      echo "  [优化建议] 中国中转建议开启 BBR:"
      echo "    echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf"
      echo "    echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf"
      echo "    sysctl -p"
    fi
    echo "==========================================================="
  else
    echo "❌ 服务启动失败，最近日志："
    journalctl -u "${SERVICE_NAME}" -n 40 --no-pager || true
    exit 1
  fi
}

show_menu() {
  local active enabled ver
  active="$(systemctl is-active "${SERVICE_NAME}" 2>/dev/null || echo stopped)"
  enabled="$(systemctl is-enabled "${SERVICE_NAME}" 2>/dev/null || echo disabled)"
  ver="$([[ -x "${BIN_PATH}" ]] && "${BIN_PATH}" -version 2>/dev/null || echo '未安装')"
  echo "=========================================="
  echo "  acc-pro-relay 中国中转机离线运维菜单"
  echo "  状态: ${active} | 开机自启: ${enabled} | ${ver}"
  echo "=========================================="
  echo "  1) 安装 / 离线上传二进制升级"
  echo "  2) 启动服务"
  echo "  3) 停止服务"
  echo "  4) 重启服务"
  echo "  5) 开启开机自启 (systemd enable)"
  echo "  6) 关闭开机自启 (systemd disable)"
  echo "  7) 查看运行状态与日志"
  echo "  8) 卸载服务（保留数据库与配置）"
  echo "  9) 彻底卸载（清空全部数据）"
  echo "  0) 退出"
  echo "------------------------------------------"
  read -r -p "请输入选项 [0-9]: " choice
  case "${choice}" in
    1)
      if [[ ! -f "${ENV_FILE}" ]]; then
        read -r -p "管理面板监听地址 (默认 :19090): " in_adm
        [[ -n "${in_adm}" ]] && ADMIN_ADDR="${in_adm}"
        read -r -p "HTTP 反代端口 (默认 :20880，备案域名可填 :80): " in_http
        [[ -n "${in_http}" ]] && HTTP_ADDR="${in_http}"
        read -r -p "HTTPS 反代端口 (免域名留空回车，需证书填 :443): " in_https
        HTTPS_ADDR="${in_https}"
      fi
      do_install
      ;;
    2) systemctl start "${SERVICE_NAME}" && echo "✅ 已启动" ;;
    3) systemctl stop "${SERVICE_NAME}" && echo "✅ 已停止" ;;
    4) systemctl restart "${SERVICE_NAME}" && echo "✅ 已重启" ;;
    5) systemctl enable "${SERVICE_NAME}" && echo "✅ 已开启开机自启" ;;
    6) systemctl disable "${SERVICE_NAME}" && echo "✅ 已关闭开机自启" ;;
    7) do_status ;;
    8) do_uninstall 0 ;;
    9)
      read -r -p "确认彻底删除所有数据与配置？输入 YES 确认: " confirm
      if [[ "${confirm}" == "YES" ]]; then
        do_uninstall 1
      else
        echo "已取消"
      fi
      ;;
    0) exit 0 ;;
    *) echo "无效选项" ;;
  esac
}

if [[ -z "${ACTION}" ]]; then
  if [[ "${ORIG_ARGC}" -eq 0 && -t 0 ]]; then
    ACTION="menu"
  else
    ACTION="install"
  fi
fi

case "${ACTION}" in
  menu) show_menu ;;
  install) do_install ;;
  start) systemctl start "${SERVICE_NAME}" && echo "✅ 服务已启动" ;;
  stop) systemctl stop "${SERVICE_NAME}" && echo "✅ 服务已停止" ;;
  restart) systemctl restart "${SERVICE_NAME}" && echo "✅ 服务已重启" ;;
  enable) systemctl enable "${SERVICE_NAME}" && echo "✅ 已开启开机自启" ;;
  disable) systemctl disable "${SERVICE_NAME}" && echo "✅ 已关闭开机自启" ;;
  status) do_status ;;
  uninstall) do_uninstall 0 ;;
  purge) do_uninstall 1 ;;
  *) usage; exit 1 ;;
esac
