# acc-pro-relay — Go 单文件在线反代与边缘加速控制面板

专为 **中国大陆中转服务器 -> 海外源站（新加坡/香港/美西等）** 场景打造的轻量级 Go 单二进制反向代理控制面板。  
支持**在线编辑路由 / 多上游故障转移 / 内存微缓存 / TLS 证书 / IP 封禁并毫秒级无感热生效**，同时内置类似宝塔的**实时访问日志查询、在线 IP 统计、热门路径 Top 10、一键封 IP**，并提供桌面端 & 移动端自适应深色/浅色 Web UI。

---

## 核心特性

### 1. 在线编辑 · 毫秒级零中断热生效
- **纯 Go 单文件 + 内嵌前端 + 纯 Go SQLite（WAL）**：无需安装 Nginx、OpenResty、MySQL 或 Node.js。
- **路由规则热加载**：添加 / 修改 / 启停 / 删除路由、切换上游、修改缓存 TTL、改限流参数、上传或更换 SSL 证书、封禁或解封 IP，全部通过原子指针切换立即生效，**0 断线、无需重启进程**。
- **多端口 / 多域名共存**：支持共享 HTTP(`:80`) / HTTPS(`:443`) 基于 `Host + 路径前缀` 路由，也支持为单条路由动态绑定**独立端口**（如 `:8443`）并自动回收旧端口监听。

### 2. 中国中转 -> 海外源站深度优化（6,000+ 用户高并发）
- **多上游故障转移 + 熔断器 + 主动探活**：
  - 支持 `failover`（主备故障转移）、`lowest_latency`（最低延迟优先）、`round_robin`（加权轮询）。
  - 遇到网络超时、EOF、`HTTP 502 / 503 / 504` 自动无缝切换至备用上游并重试（支持小体量 JSON `POST` 如登录接口的幂等体缓冲重试，防止客户端看到 504）。
  - 后台主动探活 + 熔断器（连续失败自动熔断冷却，避免把 6,000 用户拖进慢超时）。
- **直连源站 IP + SNI / Host 覆盖**：
  - 支持直接填写源站 IP（如 `https://158.178.232.1`），分别自定义 `SNI 域名` 与回源 `Host 头`，并可开启跳过自签证书校验，完美绕开海外源站域名 DNS 污染或中间 CDN 504。
- **可选上游 SOCKS5 / HTTP(S) 中转代理**：单条上游可单独配置 `socks5://` 或 `http://` 隧道回源（例如走专线/落地跳板）。
- **抗击穿内存微缓存（`singleflight` + LRU）**：
  - 按路径前缀精准配置 TTL（如 `/9f3k2m/g0c` 缓存 60 秒，6,000 客户端并发拉取配置时回源合并为 1 次）。
  - **严格安全防串号**：携带 `Authorization`、`Cookie` 请求头或响应包含 `Set-Cookie` 时自动跳过缓存，绝不缓存登录态与私密订阅。
  - 返回 `X-Relay-Cache: HIT|MISS|BYPASS` 响应头（实际回源上游记录于后台访问日志中，不对外暴露源站地址），支持面板一键清空缓存。
- **跨海连接池调优**：长连接复用、HTTP/2 开启、可调回源超时、`WebSocket / SSE` 原生透传、透传 `X-Real-IP` / `X-Forwarded-For` / `X-Forwarded-Proto`。
- **路径白名单 / 黑名单 + 单 IP 令牌桶限流**：只放行业务路径（如 `/9f3k2m/`），直接拦截后台扫描与高频刷接口，保护海外源站 CPU。

### 3. 宝塔级实时监控 · 日志 · 在线 IP · 一键封 IP
- **总览仪表盘**：实时 QPS / 60 秒趋势柱状图、总请求数、错误率、缓存命中率、**当前在线 IP 数**、上游健康状态、**热门路径 Top 10**。
- **实时访问日志查询**：按关键字（IP / Host / 路径 / UA / 错误）、路由、请求方法、状态码分组（2xx/3xx/4xx/5xx）、时间范围组合筛选；支持查看**单条请求详情弹窗**与 **CSV 一键导出**。
- **在线 IP 监控（类似宝塔实时连接）**：按 `5 分钟 / 15 分钟 / 1 小时` 窗口查看活跃访客 IP、**IP 归属地（离线库，不外发）**、请求数、错误数、缓存命中数、流量、最近访问路径与 UA，支持按活跃时间或请求数排序。
- **全局一键封 IP / 解封**：在日志列表或在线 IP 列表点击 `封IP` 立即全局拦截（返回 `403`），支持自定义封禁时长（分钟 / 永久）与 CIDR 网段封禁，SQLite 持久化并在重启后保持生效。

### 4. 移动端自适应 UI + 一键模板
- 桌面端侧边栏 + 移动端底部固定导航栏 + 卡片化表格 + 深色/浅色主题一键切换。
- 路由管理内置 **「一键填入 acc-pro 反代模板」**，自动填入 `/9f3k2m/g0c`（60s 缓存）、路径放行规则、主备源站与 SNI/Host 示例。
- 支持整站配置 **JSON 一键导出 / 导入备份**。

---

## 快速部署

> 📖 完整图文步骤（含 **IP + 高位端口免备案部署**、**80/443 域名 HTTPS**、**宝塔共存**、**安全组放行**、**`api9.seox9.com` 配置与验证**）请直接查看 👉 **[安装教程.md](./安装教程.md)**

### 方式一：Linux 一键部署脚本（推荐用于中国中转机）

从 [Releases](https://github.com/xmg665/acc-pro-relay/releases/tag/latest) 下载对应架构的二进制与 `deploy.sh`，上传到中国服务器后执行：

```bash
chmod +x deploy.sh

# 1. 免备案直接用 IP + 高位端口访问（最常用：后台 19090，反代入口 20880，关闭 443）
sudo bash deploy.sh --local ./acc-pro-relay-linux-amd64 \
  --admin-addr :19090 \
  --http-addr :20880 \
  --https-addr ""

# 2. 有已备案域名走标准 80/443（干净服务器）
sudo bash deploy.sh --local ./acc-pro-relay-linux-amd64 \
  --admin-addr :19090 \
  --http-addr :80 \
  --https-addr :443

# 3. 或直接携带私有仓库 GitHub Token 在线安装/升级
sudo bash deploy.sh --token <你的GitHub_PAT>

# 查看状态与日志
sudo bash deploy.sh --status
```

### 方式二：直接运行单二进制（Windows / macOS / Linux）

```bash
./acc-pro-relay \
  -admin-addr :19090 \
  -http-addr :18080 \
  -https-addr "" \
  -db ./data/relay.db \
  -admin-user admin \
  -admin-pass "ChangeMe@2026!"
```

启动后访问 `http://<服务器IP>:19090` 登录面板。

### 方式三：Docker Compose

```bash
docker compose up -d --build
```

---

## 环境变量一览

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `RELAY_ADMIN_ADDR` | `:19090` | 管理面板监听地址 |
| `RELAY_HTTP_ADDR` | `:18080` | HTTP 公网反代监听地址（生产建议 `:80`，留空禁用） |
| `RELAY_HTTPS_ADDR` | `""` | HTTPS 动态 SNI 反代监听地址（生产建议 `:443`，留空禁用） |
| `RELAY_DB_PATH` | `./data/relay.db` | SQLite 数据库路径 |
| `RELAY_ADMIN_USER` | `admin` | 首次启动初始化的管理员用户名 |
| `RELAY_ADMIN_PASSWORD` | `Admin@123456` | 首次启动初始化的管理员密码（仅首次生效） |
| `RELAY_ADMIN_PATH` | `""` | 可选后台隐藏路径前缀（例如 `/my-secret-panel`） |
| `RELAY_SECURE_COOKIE` | `false` | 后台前面挂 HTTPS 时可设为 `true` |
| `RELAY_IP2REGION_V4` | `""` | 可选，自定义 IPv4 归属地库 `ip2region_v4.xdb` 路径（默认用内置库；也可直接放到数据库同目录） |
| `RELAY_IP2REGION_V6` | `""` | 可选，IPv6 归属地库 `ip2region_v6.xdb` 路径（约 37 MB，未配置时 IPv6 不显示归属地；也可直接放到数据库同目录） |

---

## 中国中转服务器最佳实践

1. **开启 Linux TCP BBR**：跨海高丢包链路开启 BBR 可显著提升回源吞吐并降低尾延迟：
   ```bash
   echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf
   echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf
   sysctl -p
   ```
2. **源站 Nginx 信任中转机真实 IP（宝塔面板）**：  
   在源站（如 `158.178.232.1`）Nginx 网站配置或 `http` 块中加入中国中转机的公网 IP，防止源站日志或限流误伤中转机：
   ```nginx
   set_real_ip_from <中国中转机IP>;
   real_ip_header X-Real-IP;
   real_ip_recursive on;
   ```
3. **客户端 API 压缩、防 CDN 假绿与超时（内置，默认开启）**：中转已内置等同下列 Nginx 配置的 gzip（「设置 → 客户端 API gzip 压缩」可调），源站无需再为中转单独开启：
   ```nginx
   gzip on;
   gzip_min_length 1k;
   gzip_comp_level 5;
   gzip_vary on;
   gzip_types text/plain text/css application/json application/javascript text/xml application/xml text/yaml application/x-yaml;
   ```
   上游在 CDN 后面时，探活自动绕过 CDN 缓存；CDN 返回 `STALE` 视为源站故障并切备用上游，`HIT` 不算健康证明。还有备用上游时，单次等待响应头最长 5–10 秒即切换。
4. **隐藏后台端口**：安全组仅对自己的固定 IP 开放 `:19090`，或设置 `RELAY_ADMIN_PATH=/随机路径` 防止扫描。
5. **SSL 证书热加载**：在「SSL 证书」页粘贴域名的 PEM 公钥（含中间证书链）与私钥，即可在 `:443` 毫秒级热生效，支持泛域名 `*.example.com`。
