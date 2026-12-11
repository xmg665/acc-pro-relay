# 修改记录

## 2026-12-11（在线更新上传进度与执行记录）
- **修改文件**：
  - `internal/admin/sysops.go`、`internal/admin/server_test.go`
  - `web/static/js/app.js`、`web/static/css/styles.css`
- **修改原因**：「设置 → 国内机离线上传在线更新」上传大文件时没有任何进度反馈，失败时也看不到卡在哪一步。现改为：
  1. 前端改用 XHR 上传，实时显示进度条、百分比、已传/总大小、速度与剩余时间；上传完成后进度条切换为「服务器校验中」动画。
  2. 后端 `POST /api/system/upload-update` 成功与失败响应均返回 `steps` 执行记录（定位程序、接收文件、文件头校验、写入临时文件 + SHA256、版本自检、备份 .bak、原子替换、重启），每步带时间与耗时。
  3. 前端展示「📋 执行记录」，并保存到浏览器本地，服务重启刷新后仍可查看，且自动比对当前运行版本与上传版本是否一致。
- **验证情况**：已测（`node --check web/static/js/app.js`、`go vet ./...`、`go test ./...` 通过；上传更新测试新增成功/失败响应 `steps` 字段断言）。

## 2026-12-11
- **修改文件**：
  - `internal/geoip/geoip.go`、`internal/geoip/geoip_test.go`、`internal/geoip/db/ip2region_v4.xdb.gz`（新增）
  - `internal/proxy/engine.go`、`internal/admin/server.go`、`internal/model/models.go`、`cmd/relay/main.go`
  - `web/static/js/app.js`、`web/static/css/styles.css`、`README.md`、`go.mod`、`go.sum`
- **修改原因**：在线 IP / 访问日志 / 封禁黑名单 / 总览中显示客户端 IP 归属地（国家 省份 城市 运营商）。使用 ip2region 离线库（IPv4 库 gzip 内置进二进制，约 +4 MB），查询全程本地完成不外发 IP，并带内存缓存；在线 IP 与日志搜索支持按归属地搜索（如「广东」「移动」）；CSV 导出新增「归属地」列。IPv6 需另外放置 `ip2region_v6.xdb`。
- **验证情况**：已测（`go vet ./...`、`go test ./...`、`go test -race ./internal/geoip/` 通过；本地启动后 `/api/bans` 返回 `geo` 字段正确）。

## 2026-12-08
- **修改文件**：
  - `internal/proxy/engine.go`
  - `internal/proxy/engine_test.go`（新增）
  - `internal/admin/server.go`
  - `internal/admin/server_test.go`
  - `internal/store/sqlite.go`
  - `internal/model/models.go`
  - `web/static/js/app.js`
  - `web/static/index.html`
  - `安装教程.md`
- **修改原因**：修复中转机持续每 30 秒主动探活 `/9f3k2m/g0c`（`User-Agent: acc-pro-relay-probe/1.0`）刷爆源站日志与反复重建连接的问题：
  1. 主动探活改为智能调度：代理总开关暂停、路由空闲无近期流量、单上游、主备模式下主源健康时的备用源、或已有近期真实流量验证健康时自动跳过探活，并对齐路径微缓存 TTL 避免绕过缓存打源站；仅在故障恢复或需要测速比较的活跃多主场景下探活。
  2. 探活复用上游现有 `http.Transport` 连接池，并将响应体排空上限从 `4 KB` 提升至 `256 KB`，确保 HTTP/1.1 长连接与 HTTP/2 真正复用；热重载/关闭引擎时清理旧连接池空闲连接。
  3. 手动「测速探活」接口（`POST /api/routes/{id}/probe`）改为复用连接池并同步刷新引擎健康状态与延迟展示。
  4. 默认探活间隔由 `30s` 调整为 `300s`，前端模板与新建路由默认关闭定时探活（留空，靠真实流量被动故障切换与熔断），并在路由编辑弹窗中开放「主动探活间隔 (秒)」配置项。
- **验证情况**：已测（本地 `go vet ./...`、`go test -v -count=1 ./...` 全部通过，含 5 组新增探活跳过/长连接复用/故障恢复/手动探活测试；`linux/amd64` 交叉编译通过；已推送 `main` 触发 GitHub Actions CI 与自动构建发布）。
