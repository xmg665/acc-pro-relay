package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/config"
	"github.com/xmg665/acc-pro-relay/internal/geoip"
	"github.com/xmg665/acc-pro-relay/internal/model"
	"github.com/xmg665/acc-pro-relay/internal/proxy"
	"github.com/xmg665/acc-pro-relay/internal/store"
)

const sessionCookieName = "relay_admin_sid"

type Server struct {
	cfg      config.Config
	store    *store.Store
	engine   *proxy.Engine
	staticFS fs.FS
	mux      *http.ServeMux
	sysHooks *SysOpsHooks

	loginMu   sync.Mutex
	loginHits map[string][]time.Time
}

func (s *Server) SetSysOpsHooks(h *SysOpsHooks) {
	s.sysHooks = h
}

func NewServer(cfg config.Config, st *store.Store, eng *proxy.Engine, staticFS fs.FS) *Server {
	s := &Server{
		cfg:       cfg,
		store:     st,
		engine:    eng,
		staticFS:  staticFS,
		mux:       http.NewServeMux(),
		loginHits: make(map[string][]time.Time),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Optional secret admin path prefix stripping
		if s.cfg.AdminPath != "" {
			if r.URL.Path == "/api/health" {
				s.mux.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == s.cfg.AdminPath {
				http.Redirect(w, r, s.cfg.AdminPath+"/", http.StatusFound)
				return
			}
			if !strings.HasPrefix(r.URL.Path, s.cfg.AdminPath+"/") {
				http.NotFound(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, s.cfg.AdminPath)
			if r2.URL.Path == "" {
				r2.URL.Path = "/"
			}
			r = r2
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/auth/me", s.handleMe)
	s.mux.HandleFunc("PUT /api/auth/password", s.requireAuth(s.handleChangePassword))

	s.mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.handleDashboard))
	s.mux.HandleFunc("GET /api/routes", s.requireAuth(s.handleListRoutes))
	s.mux.HandleFunc("POST /api/routes", s.requireAuth(s.handleCreateRoute))
	s.mux.HandleFunc("PUT /api/routes/{id}", s.requireAuth(s.handleUpdateRoute))
	s.mux.HandleFunc("PATCH /api/routes/{id}/toggle", s.requireAuth(s.handleToggleRoute))
	s.mux.HandleFunc("DELETE /api/routes/{id}", s.requireAuth(s.handleDeleteRoute))
	s.mux.HandleFunc("POST /api/routes/{id}/probe", s.requireAuth(s.handleProbeRoute))
	s.mux.HandleFunc("POST /api/probe", s.requireAuth(s.handleProbeAdHoc))

	s.mux.HandleFunc("POST /api/cache/purge", s.requireAuth(s.handlePurgeCache))
	s.mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleLogs))
	s.mux.HandleFunc("DELETE /api/logs", s.requireAuth(s.handleClearLogs))
	s.mux.HandleFunc("GET /api/logs/export", s.requireAuth(s.handleExportLogsCSV))
	s.mux.HandleFunc("GET /api/online-ips", s.requireAuth(s.handleOnlineIPs))
	s.mux.HandleFunc("GET /api/bans", s.requireAuth(s.handleListBans))
	s.mux.HandleFunc("POST /api/bans", s.requireAuth(s.handleBanIP))
	s.mux.HandleFunc("DELETE /api/bans", s.requireAuth(s.handleUnbanIP))

	s.mux.HandleFunc("GET /api/certs", s.requireAuth(s.handleListCerts))
	s.mux.HandleFunc("POST /api/certs", s.requireAuth(s.handleCreateCert))
	s.mux.HandleFunc("PUT /api/certs/{id}", s.requireAuth(s.handleUpdateCert))
	s.mux.HandleFunc("DELETE /api/certs/{id}", s.requireAuth(s.handleDeleteCert))

	s.mux.HandleFunc("GET /api/settings", s.requireAuth(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/settings", s.requireAuth(s.handleSaveSettings))
	s.mux.HandleFunc("GET /api/export", s.requireAuth(s.handleExport))
	s.mux.HandleFunc("POST /api/import", s.requireAuth(s.handleImport))

	s.mux.HandleFunc("GET /api/system/info", s.requireAuth(s.handleSystemInfo))
	s.mux.HandleFunc("POST /api/system/proxy-switch", s.requireAuth(s.handleProxySwitch))
	s.mux.HandleFunc("POST /api/system/autostart", s.requireAuth(s.handleSystemAutostart))
	s.mux.HandleFunc("POST /api/system/restart", s.requireAuth(s.handleSystemRestart))
	s.mux.HandleFunc("POST /api/system/upload-update", s.requireAuth(s.handleUploadUpdate))
	s.mux.HandleFunc("POST /api/system/uninstall", s.requireAuth(s.handleSystemUninstall))

	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "接口不存在")
				return
			}
			w.Header().Set("Cache-Control", "no-cache, must-revalidate")
			clean := strings.TrimPrefix(r.URL.Path, "/")
			if clean == "" {
				clean = "index.html"
			}
			if _, err := fs.Stat(s.staticFS, clean); err != nil {
				data, rerr := fs.ReadFile(s.staticFS, "index.html")
				if rerr != nil {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(data)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}
}

func (s *Server) reloadEngine() (int, []string, error) {
	routes, err := s.store.ListRoutes()
	if err != nil {
		return 0, nil, err
	}
	settings, err := s.store.GetSettings()
	if err != nil {
		return 0, nil, err
	}
	certs, err := s.store.ListCerts(true)
	if err != nil {
		return 0, nil, err
	}
	active, warnings := s.engine.Reload(routes, settings, certs)
	return active, warnings, nil
}

// --- Auth middleware & handlers ---

type ctxKey struct{}

func currentAdmin(r *http.Request) *store.AdminUser {
	if v := r.Context().Value(ctxKey{}); v != nil {
		if u, ok := v.(*store.AdminUser); ok {
			return u
		}
	}
	return nil
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := readSessionToken(r)
		u, err := s.store.GetAdminBySession(tok)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "请先登录管理后台")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, u)
		next(w, r.WithContext(ctx))
	}
}

func readSessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (s *Server) allowLoginAttempt(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	list := s.loginHits[ip]
	kept := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 15 {
		s.loginHits[ip] = kept
		return false
	}
	s.loginHits[ip] = append(kept, now)
	return true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"app":  "acc-pro-relay",
		"time": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	settings, _ := s.store.GetSettings()
	u, _ := s.store.GetAdminBySession(readSessionToken(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": u != nil,
		"user":          u,
		"site_title":    settings.SiteTitle,
		"http_addr":     s.cfg.HTTPAddr,
		"https_addr":    s.cfg.HTTPSAddr,
		"admin_addr":    s.cfg.AdminAddr,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip == "" {
		ip = r.RemoteAddr
	}
	if !s.allowLoginAttempt(ip) {
		writeError(w, http.StatusTooManyRequests, "登录尝试过于频繁，请 1 分钟后再试")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	u, err := s.store.AuthenticateAdmin(req.Username, req.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	tok, err := s.store.CreateSession(u.ID, 7*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SecureCookie,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"user":  u,
		"token": tok,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.store.DeleteSession(readSessionToken(r))
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := currentAdmin(r)
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "新密码长度至少 6 位")
		return
	}
	if err := s.store.UpdateAdminPassword(u.ID, req.OldPassword, req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "密码修改成功"})
}

// --- Dashboard & Logs ---

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	settings, _ := s.store.GetSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"metrics":    s.engine.Metrics(),
		"settings":   settings,
		"http_addr":  s.cfg.HTTPAddr,
		"https_addr": s.cfg.HTTPSAddr,
		"admin_addr": s.cfg.AdminAddr,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 150
	}
	routeID, _ := strconv.ParseInt(q.Get("route_id"), 10, 64)
	sinceMin, _ := strconv.Atoi(q.Get("since"))
	statusClass := q.Get("status")
	method := q.Get("method")
	search := q.Get("q")
	writeJSON(w, http.StatusOK, map[string]any{
		"items": s.engine.AccessLogs(limit, routeID, statusClass, method, sinceMin, search),
	})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	s.engine.ClearLogs()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "访问日志已清空"})
}

func (s *Server) handleExportLogsCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	routeID, _ := strconv.ParseInt(q.Get("route_id"), 10, 64)
	sinceMin, _ := strconv.Atoi(q.Get("since"))
	items := s.engine.AccessLogs(1000, routeID, q.Get("status"), q.Get("method"), sinceMin, q.Get("q"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="relay-access-logs.csv"`)
	_, _ = w.Write([]byte("\xEF\xBB\xBF时间,状态,缓存,耗时ms,方法,域名,路径,客户端IP,归属地,上游,UserAgent,错误\n"))
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `"`, `""`)
		return `"` + s + `"`
	}
	for _, l := range items {
		line := fmt.Sprintf("%s,%d,%s,%d,%s,%s,%s,%s,%s,%s,%s,%s\n",
			esc(l.Time.Local().Format("2006-01-02 15:04:05")),
			l.Status, esc(l.CacheStatus), l.LatencyMs, esc(l.Method),
			esc(l.Host), esc(l.Path), esc(l.ClientIP), esc(l.Geo), esc(l.Upstream),
			esc(l.UserAgent), esc(l.Error),
		)
		_, _ = w.Write([]byte(line))
	}
}

func (s *Server) handleOnlineIPs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	windowMin, _ := strconv.Atoi(q.Get("window"))
	if windowMin <= 0 {
		windowMin = 60
	}
	sortBy := q.Get("sort")
	search := q.Get("q")
	items, onlineCount := s.engine.OnlineIPs(windowMin, sortBy, search)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":        items,
		"online_count": onlineCount,
		"total_count":  len(items),
	})
}

func (s *Server) handleListBans(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListBannedIPs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取封禁列表失败")
		return
	}
	s.engine.ReloadBans(list)
	for i := range list {
		list[i].Geo = geoip.LookupCIDR(list[i].IP)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleBanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP         string `json:"ip"`
		Reason     string `json:"reason"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if req.IP == "" {
		writeError(w, http.StatusBadRequest, "请填写要封禁的 IP 或 CIDR")
		return
	}
	if strings.Contains(req.IP, "/") {
		if _, _, err := net.ParseCIDR(req.IP); err != nil {
			writeError(w, http.StatusBadRequest, "CIDR 网段格式无效")
			return
		}
	} else if net.ParseIP(req.IP) == nil {
		writeError(w, http.StatusBadRequest, "IP 地址格式无效")
		return
	}
	item, err := s.store.BanIP(req.IP, req.Reason, req.TTLMinutes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "封禁失败: "+err.Error())
		return
	}
	if list, err := s.store.ListBannedIPs(); err == nil {
		s.engine.ReloadBans(list)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"ban":     item,
		"message": fmt.Sprintf("已全站封禁 %s 并立即生效", req.IP),
	})
}

func (s *Server) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		var req struct {
			IP string `json:"ip"`
		}
		_ = decodeJSON(r, &req)
		ip = strings.TrimSpace(req.IP)
	}
	if ip == "" {
		writeError(w, http.StatusBadRequest, "缺少要解封的 IP")
		return
	}
	if err := s.store.UnbanIP(ip); err != nil {
		writeError(w, http.StatusInternalServerError, "解封失败")
		return
	}
	if list, err := s.store.ListBannedIPs(); err == nil {
		s.engine.ReloadBans(list)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": fmt.Sprintf("已解封 %s 并立即生效", ip),
	})
}

func (s *Server) handlePurgeCache(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteID int64 `json:"route_id"`
	}
	_ = decodeJSON(r, &req)
	removed := s.engine.PurgeCache(req.RouteID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
		"message": fmt.Sprintf("已清理 %d 条缓存记录", removed),
	})
}

// --- Routes CRUD (live hot-reload!) ---

func validateRoute(r *model.Route) error {
	store.NormalizeRoute(r)
	if r.Name == "" {
		return errors.New("请填写路由名称")
	}
	if len(r.Upstreams) == 0 {
		return errors.New("请至少配置 1 个上游源站")
	}
	hasEnabled := false
	for _, u := range r.Upstreams {
		if u.URL == "" {
			return errors.New("上游源站 URL 不能为空")
		}
		if !strings.HasPrefix(u.URL, "http://") && !strings.HasPrefix(u.URL, "https://") {
			return fmt.Errorf("上游地址 %q 必须以 http:// 或 https:// 开头", u.URL)
		}
		if u.Enabled {
			hasEnabled = true
		}
	}
	if !hasEnabled {
		return errors.New("至少启用 1 个上游源站")
	}
	if r.ListenPort < 0 || r.ListenPort > 65535 {
		return errors.New("独立监听端口必须在 0~65535 之间")
	}
	return nil
}

func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取路由列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  list,
		"health": s.engine.Metrics().UpstreamHealth,
	})
}

func (s *Server) handleCreateRoute(w http.ResponseWriter, r *http.Request) {
	var route model.Route
	if err := decodeJSON(r, &route); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	if err := validateRoute(&route); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.store.CreateRoute(&route)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存路由失败")
		return
	}
	_, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":       true,
		"route":    created,
		"warnings": warnings,
		"message":  "路由已保存并立即热生效",
	})
}

func (s *Server) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的路由 ID")
		return
	}
	var route model.Route
	if err := decodeJSON(r, &route); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	if err := validateRoute(&route); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.UpdateRoute(id, &route)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "路由不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新路由失败")
		return
	}
	s.engine.PurgeCache(id)
	_, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"route":    updated,
		"warnings": warnings,
		"message":  "路由已更新并立即热生效",
	})
}

func (s *Server) handleToggleRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的路由 ID")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	updated, err := s.store.ToggleRoute(id, req.Enabled)
	if err != nil {
		writeError(w, http.StatusNotFound, "路由不存在")
		return
	}
	_, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"route":    updated,
		"warnings": warnings,
	})
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的路由 ID")
		return
	}
	if err := s.store.DeleteRoute(id); err != nil {
		writeError(w, http.StatusNotFound, "路由不存在")
		return
	}
	s.engine.PurgeCache(id)
	_, _, _ = s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "路由已删除并热生效"})
}

func (s *Server) handleProbeRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的路由 ID")
		return
	}
	route, err := s.store.GetRoute(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "路由不存在")
		return
	}
	results := make([]model.UpstreamHealth, 0, len(route.Upstreams))
	for _, u := range route.Upstreams {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		res := s.engine.ProbeRouteUpstream(ctx, *route, u)
		cancel()
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

func (s *Server) handleProbeAdHoc(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Upstream        model.Upstream `json:"upstream"`
		HealthCheckPath string         `json:"health_check_path"`
		ConnectTimeout  int            `json:"connect_timeout_sec"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(req.Upstream.URL) == "" {
		writeError(w, http.StatusBadRequest, "请填写上游地址")
		return
	}
	tmpRoute := model.Route{
		HealthCheckPath:   req.HealthCheckPath,
		ConnectTimeoutSec: req.ConnectTimeout,
	}
	if tmpRoute.ConnectTimeoutSec <= 0 {
		tmpRoute.ConnectTimeoutSec = 6
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res := s.engine.ProbeSingle(ctx, tmpRoute, req.Upstream)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

// --- TLS Certs ---

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListCerts(false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取证书列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	domains, notAfter, issuer, err := proxy.ParseCertMetadata(req.CertPEM, req.KeyPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" && len(domains) > 0 {
		req.Name = domains[0]
	}
	created, err := s.store.CreateCert(&model.TLSCert{
		Name:     req.Name,
		Domains:  domains,
		CertPEM:  req.CertPEM,
		KeyPEM:   req.KeyPEM,
		NotAfter: notAfter,
		Issuer:   issuer,
		Enabled:  req.Enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存证书失败")
		return
	}
	created.KeyPEM = ""
	_, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":       true,
		"cert":     created,
		"warnings": warnings,
		"message":  "HTTPS 证书已部署并立即热生效",
	})
}

func (s *Server) handleUpdateCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的证书 ID")
		return
	}
	existing, err := s.store.GetCert(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "证书不存在")
		return
	}
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	certPEM := strings.TrimSpace(req.CertPEM)
	if certPEM == "" {
		certPEM = existing.CertPEM
	}
	keyPEM := strings.TrimSpace(req.KeyPEM)
	if keyPEM == "" {
		keyPEM = existing.KeyPEM
	}
	domains, notAfter, issuer, err := proxy.ParseCertMetadata(certPEM, keyPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.UpdateCert(id, &model.TLSCert{
		Name:     req.Name,
		Domains:  domains,
		CertPEM:  certPEM,
		KeyPEM:   keyPEM,
		NotAfter: notAfter,
		Issuer:   issuer,
		Enabled:  req.Enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "更新证书失败")
		return
	}
	updated.KeyPEM = ""
	_, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"cert":     updated,
		"warnings": warnings,
		"message":  "证书已更新并热生效",
	})
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的证书 ID")
		return
	}
	if err := s.store.DeleteCert(id); err != nil {
		writeError(w, http.StatusNotFound, "证书不存在")
		return
	}
	_, _, _ = s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "证书已删除"})
}

// --- Settings & Export/Import ---

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	gs, err := s.store.GetSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取全局设置失败")
		return
	}
	writeJSON(w, http.StatusOK, gs)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	prev, _ := s.store.GetSettings()
	// Start from saved settings so fields omitted by older panels (e.g. gzip_*) keep their values.
	gs := prev
	if err := decodeJSON(r, &gs); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	// Preserve master proxy pause switch managed by /api/system/proxy-switch
	gs.ProxyPaused = prev.ProxyPaused
	if err := s.store.SaveSettings(gs); err != nil {
		writeError(w, http.StatusInternalServerError, "保存设置失败")
		return
	}
	_, warnings, _ := s.reloadEngine()
	saved, _ := s.store.GetSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": saved,
		"warnings": warnings,
		"message":  "全局参数已保存并立即生效",
	})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	gs, _ := s.store.GetSettings()
	routes, _ := s.store.ListRoutes()
	bundle := model.ExportBundle{
		ExportedAt: time.Now().UTC(),
		Version:    "1.0",
		Settings:   gs,
		Routes:     routes,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="acc-pro-relay-backup.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	var bundle model.ExportBundle
	if err := decodeJSON(r, &bundle); err != nil {
		writeError(w, http.StatusBadRequest, "导入 JSON 格式错误: "+err.Error())
		return
	}
	for i := range bundle.Routes {
		if err := validateRoute(&bundle.Routes[i]); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("第 %d 条路由校验失败: %v", i+1, err))
			return
		}
	}
	if err := s.store.SaveSettings(bundle.Settings); err != nil {
		writeError(w, http.StatusInternalServerError, "恢复全局设置失败")
		return
	}
	if err := s.store.ReplaceAllRoutes(bundle.Routes); err != nil {
		writeError(w, http.StatusInternalServerError, "恢复路由失败")
		return
	}
	s.engine.PurgeCache(0)
	active, warnings, _ := s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"active_routes": active,
		"warnings":      warnings,
		"message":       fmt.Sprintf("已导入 %d 条路由并立即热生效", len(bundle.Routes)),
	})
}

// --- JSON helpers ---

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
