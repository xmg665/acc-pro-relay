package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xproxy "golang.org/x/net/proxy"
	"golang.org/x/sync/singleflight"

	"github.com/xmg665/acc-pro-relay/internal/geoip"
	"github.com/xmg665/acc-pro-relay/internal/model"
)

const (
	maxRetryableBodyBytes    = 256 << 10 // 256 KB: safely covers login/API JSON payloads
	circuitThreshold         = 3
	circuitCooldown          = 15 * time.Second
	defaultHealthIntervalSec = 300
	minHealthInterval        = 10 * time.Second
	routeRecoveryProbeWindow = 5 * time.Minute
	probeBodyDrainLimit      = 256 << 10 // drain up to 256 KB so HTTP/1.1 keep-alive connections are reused
)

var errTooLargeForCache = errors.New("response exceeds cache max_body_kb")

type compiledUpstream struct {
	cfg       model.Upstream
	parsedURL *url.URL
	transport *http.Transport
	key       string
}

type compiledRoute struct {
	cfg         model.Route
	domains     map[string]struct{}
	wildDomains []string // ".example.com"
	matchAny    bool
	whitelist   *IPMatcher
	blacklist   *IPMatcher
	primaries   []*compiledUpstream
	backups     []*compiledUpstream
	rrCounter   atomic.Uint64
}

type routerSnapshot struct {
	version  int64
	settings model.GlobalSettings
	routes   []*compiledRoute
	totalAll int
}

type upstreamHealthState struct {
	mu            sync.RWMutex
	routeID       int64
	upstreamURL   string
	healthy       bool
	latencyMs     int64
	statusCode    int
	lastError     string
	failStreak    int
	circuitUntil  time.Time
	checkedAt     time.Time
	lastTrafficAt time.Time
	lastProbeAt   time.Time
	probing       atomic.Bool
}

type routeCounters struct {
	routeID             int64
	routeName           string
	requests            atomic.Int64
	errors5xx           atomic.Int64
	cacheHits           atomic.Int64
	totalLatMs          atomic.Int64
	lastTrafficUnixNano atomic.Int64
}

type Engine struct {
	startedAt time.Time
	snap      atomic.Pointer[routerSnapshot]
	version   atomic.Int64

	cache   *MemoryCache
	sfGroup singleflight.Group
	limiter *RateLimiter
	tlsMgr  *TLSManager

	// Global atomic metrics
	activeConns  atomic.Int64
	totalReqs    atomic.Int64
	status2xx    atomic.Int64
	status3xx    atomic.Int64
	status4xx    atomic.Int64
	status5xx    atomic.Int64
	blockedCount atomic.Int64
	rateLimited  atomic.Int64
	cacheHits    atomic.Int64
	cacheMisses  atomic.Int64
	bytesIn      atomic.Int64
	bytesOut     atomic.Int64
	totalLatMs   atomic.Int64

	// 60-second QPS buckets
	qpsMu      sync.Mutex
	qpsSec     [60]int64
	qpsCounts  [60]int64

	// Per-route counters
	routeStatsMu sync.RWMutex
	routeStats   map[int64]*routeCounters

	// Upstream health tracking
	healthMu sync.RWMutex
	health   map[string]*upstreamHealthState // key: "routeID|url"

	// Global IP ban list (hot-reloaded from SQLite)
	banMu      sync.RWMutex
	banMatcher *IPMatcher
	banList    map[string]time.Time // ip -> expiresAt (zero = permanent)

	// Online / active client IP stats
	ipStatsMu sync.RWMutex
	ipStats   map[string]*clientIPRecord
	ipLastGC  time.Time

	// Top paths stats
	pathStatsMu sync.RWMutex
	pathStats   map[string]*pathCounter

	// Ring buffer access logs
	logMu   sync.RWMutex
	logBuf  []model.AccessLogEntry
	logCap  int
	logNext int64

	// Dedicated per-port HTTP listeners
	portMu        sync.Mutex
	portListeners map[int]*http.Server

	stopCtx    context.Context
	stopCancel context.CancelFunc
	stopCh     chan struct{}
	once       sync.Once
}

type clientIPRecord struct {
	ip            string
	requests      int64
	bytesOut      int64
	err4xx        int64
	err5xx        int64
	cacheHits     int64
	lastPath      string
	lastRouteName string
	lastUA        string
	firstSeen     time.Time
	lastSeen      time.Time
}

type pathCounter struct {
	path       string
	requests   int64
	cacheHits  int64
	errors5xx  int64
	totalLatMs int64
}

func NewEngine() *Engine {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	e := &Engine{
		startedAt:     time.Now().UTC(),
		cache:         NewMemoryCache(2000, 64),
		limiter:       NewRateLimiter(),
		tlsMgr:        NewTLSManager(),
		routeStats:    make(map[int64]*routeCounters),
		health:        make(map[string]*upstreamHealthState),
		banMatcher:    NewIPMatcher(nil),
		banList:       make(map[string]time.Time),
		ipStats:       make(map[string]*clientIPRecord),
		ipLastGC:      time.Now(),
		pathStats:     make(map[string]*pathCounter),
		logCap:        500,
		logBuf:        make([]model.AccessLogEntry, 0, 500),
		portListeners: make(map[int]*http.Server),
		stopCtx:       stopCtx,
		stopCancel:    stopCancel,
		stopCh:        make(chan struct{}),
	}
	e.snap.Store(&routerSnapshot{
		settings: model.DefaultGlobalSettings(),
	})
	go e.healthLoop()
	return e
}

func (e *Engine) TLSManager() *TLSManager {
	return e.tlsMgr
}

func (e *Engine) Close() {
	e.once.Do(func() {
		if e.stopCancel != nil {
			e.stopCancel()
		}
		close(e.stopCh)
	})
	if snap := e.snap.Load(); snap != nil {
		closeSnapshotIdleConns(snap)
	}
	e.portMu.Lock()
	defer e.portMu.Unlock()
	for port, srv := range e.portListeners {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
		delete(e.portListeners, port)
	}
}

func closeSnapshotIdleConns(snap *routerSnapshot) {
	if snap == nil {
		return
	}
	for _, cr := range snap.routes {
		for _, u := range cr.primaries {
			u.transport.CloseIdleConnections()
		}
		for _, u := range cr.backups {
			u.transport.CloseIdleConnections()
		}
	}
}

func (e *Engine) PurgeCache(routeID int64) int {
	if routeID > 0 {
		return e.cache.PurgeRoute(routeID)
	}
	return e.cache.PurgeAll()
}

func (e *Engine) ReloadBans(bans []model.BannedIP) {
	now := time.Now().UTC()
	entries := make([]string, 0, len(bans))
	banMap := make(map[string]time.Time, len(bans))
	for _, b := range bans {
		if b.ExpiresAt != nil && now.After(*b.ExpiresAt) {
			continue
		}
		entries = append(entries, b.IP)
		if b.ExpiresAt != nil {
			banMap[b.IP] = *b.ExpiresAt
		} else {
			banMap[b.IP] = time.Time{}
		}
	}
	matcher := NewIPMatcher(entries)
	e.banMu.Lock()
	e.banMatcher = matcher
	e.banList = banMap
	e.banMu.Unlock()
}

func (e *Engine) isGloballyBanned(ip string) bool {
	e.banMu.RLock()
	m := e.banMatcher
	exp, exact := e.banList[ip]
	e.banMu.RUnlock()
	if exact {
		if !exp.IsZero() && time.Now().UTC().After(exp) {
			return false
		}
		return true
	}
	return m != nil && m.Contains(ip)
}

func (e *Engine) ClearLogs() {
	e.logMu.Lock()
	e.logBuf = e.logBuf[:0]
	e.logMu.Unlock()
}

// Reload atomically swaps active routes, global settings, and TLS certificates with zero downtime.
func (e *Engine) Reload(routes []model.Route, settings model.GlobalSettings, certs []model.TLSCert) (int, []string) {
	e.cache.UpdateLimits(settings.CacheMaxEntries, settings.CacheMaxMemoryMB)

	e.logMu.Lock()
	if settings.LogRingSize >= 50 && settings.LogRingSize != e.logCap {
		e.logCap = settings.LogRingSize
		if len(e.logBuf) > e.logCap {
			e.logBuf = append([]model.AccessLogEntry(nil), e.logBuf[len(e.logBuf)-e.logCap:]...)
		}
	}
	e.logMu.Unlock()

	_, certErrs := e.tlsMgr.Reload(certs)

	compiled := make([]*compiledRoute, 0, len(routes))
	activeHealthKeys := make(map[string]bool)
	desiredPorts := make(map[int]bool)

	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		cr := compileRoute(r, settings)
		if len(cr.primaries) == 0 && len(cr.backups) == 0 {
			continue
		}
		compiled = append(compiled, cr)
		if r.ListenPort > 0 && r.ListenPort <= 65535 {
			desiredPorts[r.ListenPort] = true
		}

		e.routeStatsMu.Lock()
		if st, ok := e.routeStats[r.ID]; ok {
			st.routeName = r.Name
		} else {
			e.routeStats[r.ID] = &routeCounters{routeID: r.ID, routeName: r.Name}
		}
		e.routeStatsMu.Unlock()

		for _, u := range append(append([]*compiledUpstream{}, cr.primaries...), cr.backups...) {
			activeHealthKeys[u.key] = true
			e.ensureHealthState(r.ID, u.cfg.URL, u.key)
		}
	}

	// Prune removed upstream health entries
	e.healthMu.Lock()
	for k := range e.health {
		if !activeHealthKeys[k] {
			delete(e.health, k)
		}
	}
	e.healthMu.Unlock()

	// Sort routes: longer path_prefix first so specific prefix beats "/"
	sort.SliceStable(compiled, func(i, j int) bool {
		return len(compiled[i].cfg.PathPrefix) > len(compiled[j].cfg.PathPrefix)
	})

	ver := e.version.Add(1)
	prev := e.snap.Swap(&routerSnapshot{
		version:  ver,
		settings: settings,
		routes:   compiled,
		totalAll: len(routes),
	})
	closeSnapshotIdleConns(prev)

	portErrs := e.reconcilePortListeners(desiredPorts)
	return len(compiled), append(certErrs, portErrs...)
}

func (e *Engine) reconcilePortListeners(desired map[int]bool) []string {
	e.portMu.Lock()
	defer e.portMu.Unlock()

	var errs []string
	// Shut down removed ports
	for port, srv := range e.portListeners {
		if !desired[port] {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			delete(e.portListeners, port)
			log.Printf("[Relay] stopped dedicated port listener :%d", port)
		}
	}
	// Start newly requested ports
	for port := range desired {
		if _, exists := e.portListeners[port]; exists {
			continue
		}
		addr := fmt.Sprintf(":%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errs = append(errs, fmt.Sprintf("listen :%d failed: %v", port, err))
			continue
		}
		p := port
		srv := &http.Server{
			Handler:           e.HandlerForPort(p, false),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		e.portListeners[port] = srv
		go func(l net.Listener, s *http.Server, prt int) {
			log.Printf("[Relay] listening on dedicated port :%d", prt)
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[Relay] port :%d stopped: %v", prt, err)
			}
		}(ln, srv, p)
	}
	return errs
}

func compileRoute(r model.Route, gs model.GlobalSettings) *compiledRoute {
	cr := &compiledRoute{
		cfg:       r,
		domains:   make(map[string]struct{}),
		whitelist: NewIPMatcher(r.IPWhitelist),
		blacklist: NewIPMatcher(r.IPBlacklist),
	}
	if len(r.Domains) == 0 {
		cr.matchAny = true
	} else {
		for _, d := range r.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "*" || d == "" {
				cr.matchAny = true
			} else if strings.HasPrefix(d, "*.") {
				cr.wildDomains = append(cr.wildDomains, d[1:])
			} else {
				cr.domains[d] = struct{}{}
			}
		}
	}

	for _, u := range r.Upstreams {
		if !u.Enabled || strings.TrimSpace(u.URL) == "" {
			continue
		}
		pu, err := url.Parse(u.URL)
		if err != nil || pu.Host == "" {
			continue
		}
		cu := &compiledUpstream{
			cfg:       u,
			parsedURL: pu,
			transport: buildUpstreamTransport(r, u, gs),
			key:       fmt.Sprintf("%d|%s", r.ID, u.URL),
		}
		if u.Backup {
			cr.backups = append(cr.backups, cu)
		} else {
			cr.primaries = append(cr.primaries, cu)
		}
	}
	return cr
}

func buildUpstreamTransport(r model.Route, u model.Upstream, gs model.GlobalSettings) *http.Transport {
	connectTO := time.Duration(r.ConnectTimeoutSec) * time.Second
	if connectTO <= 0 {
		connectTO = 6 * time.Second
	}
	respTO := time.Duration(r.ResponseTimeoutSec) * time.Second
	if respTO <= 0 {
		respTO = 25 * time.Second
	}
	idleTO := time.Duration(gs.IdleConnTimeoutSec) * time.Second
	if idleTO <= 0 {
		idleTO = 90 * time.Second
	}
	maxIdle := gs.MaxIdleConnsPerHost
	if maxIdle < 16 {
		maxIdle = 256
	}

	sni := strings.TrimSpace(u.SNI)
	if sni == "" && strings.TrimSpace(u.HostHeader) != "" {
		sni = stripPort(u.HostHeader)
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: u.InsecureTLS, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}
	if sni != "" {
		tlsCfg.ServerName = sni
	}

	dialer := &net.Dialer{
		Timeout:   connectTO,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   connectTO,
		ResponseHeaderTimeout: respTO,
		ExpectContinueTimeout: 2 * time.Second,
		MaxIdleConns:          maxIdle * 2,
		MaxIdleConnsPerHost:   maxIdle,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       idleTO,
		ForceAttemptHTTP2:     gs.EnableHTTP2Upstream,
		DisableCompression:    true, // preserve upstream gzip/br transparently
	}

	// Optional upstream relay hop (SOCKS5 or HTTP proxy)
	if proxyRaw := strings.TrimSpace(u.UpstreamProxy); proxyRaw != "" {
		if proxyURL, err := url.Parse(proxyRaw); err == nil {
			scheme := strings.ToLower(proxyURL.Scheme)
			if scheme == "socks5" || scheme == "socks5h" {
				if d, derr := xproxy.FromURL(proxyURL, dialer); derr == nil {
					if cd, ok := d.(xproxy.ContextDialer); ok {
						tr.DialContext = cd.DialContext
					} else {
						tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
							return d.Dial(network, addr)
						}
					}
				}
			} else if scheme == "http" || scheme == "https" {
				tr.Proxy = http.ProxyURL(proxyURL)
			}
		}
	}

	return tr
}

func (e *Engine) Handler(isTLS bool) http.Handler {
	return e.HandlerForPort(0, isTLS)
}

func (e *Engine) HandlerForPort(boundPort int, isTLS bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.serveProxy(w, r, boundPort, isTLS)
	})
}

func (e *Engine) serveProxy(w http.ResponseWriter, r *http.Request, boundPort int, isTLS bool) {
	start := time.Now()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	e.totalReqs.Add(1)
	e.recordQPS(start.Unix())

	if r.ContentLength > 0 {
		e.bytesIn.Add(r.ContentLength)
	}

	snap := e.snap.Load()
	if snap.settings.ProxyPaused {
		e.blockedCount.Add(1)
		lat := time.Since(start)
		e.recordStatus(http.StatusServiceUnavailable, lat)
		w.Header().Set("Retry-After", "30")
		http.Error(w, "Service Paused", http.StatusServiceUnavailable)
		e.appendLog(model.AccessLogEntry{
			Time:        start,
			RouteName:   "[总开关已关闭]",
			ClientIP:    extractClientIP(r, ""),
			Method:      r.Method,
			Host:        r.Host,
			Path:        r.URL.RequestURI(),
			Status:      http.StatusServiceUnavailable,
			LatencyMs:   lat.Milliseconds(),
			CacheStatus: "BLOCKED",
			UserAgent:   r.UserAgent(),
			Error:       "反代总开关已关闭（维护暂停中）",
		})
		return
	}

	host := stripPort(strings.ToLower(r.Host))
	cr := matchRoute(snap.routes, host, r.URL.Path, boundPort)
	if cr == nil {
		status := snap.settings.DefaultBlockStatus
		if status != 403 {
			status = 404
		}
		e.recordStatus(status, time.Since(start))
		http.Error(w, http.StatusText(status), status)
		return
	}

	clientIP := extractClientIP(r, cr.cfg.RealIPHeader)
	rc := e.getRouteCounters(cr.cfg.ID, cr.cfg.Name)
	rc.requests.Add(1)

	// 1. Force HTTPS redirect on plain HTTP global listener
	if !isTLS && boundPort == 0 && cr.cfg.ForceHTTPS {
		target := "https://" + r.Host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		e.recordStatus(http.StatusMovedPermanently, time.Since(start))
		return
	}

	// 2. Global IP Ban + Route IP Blacklist / Whitelist
	if e.isGloballyBanned(clientIP) {
		e.blockedCount.Add(1)
		e.finishSimple(w, r, cr, rc, clientIP, http.StatusForbidden, "BLOCKED", "IP globally banned", start)
		return
	}
	if !cr.blacklist.Empty() && cr.blacklist.Contains(clientIP) {
		e.blockedCount.Add(1)
		e.finishSimple(w, r, cr, rc, clientIP, http.StatusForbidden, "BLOCKED", "IP blacklisted", start)
		return
	}
	if !cr.whitelist.Empty() && !cr.whitelist.Contains(clientIP) {
		e.blockedCount.Add(1)
		e.finishSimple(w, r, cr, rc, clientIP, http.StatusForbidden, "BLOCKED", "IP not in whitelist", start)
		return
	}

	// 3. Path Blocklist / Allowlist (stops scanner noise before hitting origin!)
	if isPathBlocked(r.URL.Path, cr.cfg.BlockedPaths) ||
		(len(cr.cfg.AllowedPaths) > 0 && !isPathAllowed(r.URL.Path, cr.cfg.AllowedPaths)) {
		e.blockedCount.Add(1)
		st := snap.settings.DefaultBlockStatus
		if st != 403 && st != 404 {
			st = 404
		}
		e.finishSimple(w, r, cr, rc, clientIP, st, "BLOCKED", "path filtered", start)
		return
	}

	// 4. Per-IP Token Bucket Rate Limiter
	if cr.cfg.RateLimitRPM > 0 {
		rlKey := fmt.Sprintf("%d|%s", cr.cfg.ID, clientIP)
		if !e.limiter.Allow(rlKey, cr.cfg.RateLimitRPM, cr.cfg.RateLimitBurst) {
			e.rateLimited.Add(1)
			w.Header().Set("Retry-After", "10")
			e.finishSimple(w, r, cr, rc, clientIP, http.StatusTooManyRequests, "RATELIMIT", "rate limit exceeded", start)
			return
		}
	}

	// Record real client traffic timestamp on this route (covers cached, WS, and dynamic requests)
	rc.lastTrafficUnixNano.Store(start.UTC().UnixNano())

	// 5. Smart Micro-Cache + Singleflight (only GET/HEAD without Authorization/Cookie!)
	if cacheRule := matchCacheRule(r, cr.cfg.CacheRules); cacheRule != nil && cacheRule.TTLSeconds > 0 {
		e.serveCached(w, r, cr, rc, snap.settings, cacheRule, clientIP, isTLS, start)
		return
	}

	// 6. WebSocket upgrade pass-through
	if cr.cfg.WebSocketEnabled && isWebSocketRequest(r) {
		e.serveWebSocket(w, r, cr, rc, snap.settings, clientIP, isTLS, start)
		return
	}

	// 7. Standard dynamic HTTP reverse proxy with multi-upstream failover & retry
	e.serveDynamic(w, r, cr, rc, snap.settings, clientIP, isTLS, start)
}

func (e *Engine) serveCached(
	w http.ResponseWriter,
	r *http.Request,
	cr *compiledRoute,
	rc *routeCounters,
	gs model.GlobalSettings,
	rule *model.CacheRule,
	clientIP string,
	isTLS bool,
	start time.Time,
) {
	cacheKey := fmt.Sprintf("%d|%s|%s", cr.cfg.ID, strings.ToLower(r.Host), r.URL.RequestURI())
	if hit, ok := e.cache.Get(cacheKey); ok {
		e.cacheHits.Add(1)
		rc.cacheHits.Add(1)
		hitBytes := writeCachedResponse(w, r, hit, cr, gs, "HIT")
		lat := time.Since(start)
		e.bytesOut.Add(hitBytes)
		e.recordStatus(hit.StatusCode, lat)
		rc.totalLatMs.Add(lat.Milliseconds())
		e.appendLog(model.AccessLogEntry{
			Time:        start,
			RouteID:     cr.cfg.ID,
			RouteName:   cr.cfg.Name,
			ClientIP:    clientIP,
			Method:      r.Method,
			Host:        r.Host,
			Path:        r.URL.RequestURI(),
			Status:      hit.StatusCode,
			LatencyMs:   lat.Milliseconds(),
			BytesOut:    hitBytes,
			CacheStatus: "HIT",
			Upstream:    "memory-cache",
			UserAgent:   r.UserAgent(),
		})
		return
	}

	e.cacheMisses.Add(1)

	type sfResult struct {
		resp       *CachedResponse
		upstream   string
		cacheable  bool
		statusCode int
		headers    http.Header
		body       []byte
	}

	val, err, _ := e.sfGroup.Do(cacheKey, func() (any, error) {
		// Re-check inside singleflight in case another caller just populated it
		if hit, ok := e.cache.Get(cacheKey); ok {
			return &sfResult{resp: hit, upstream: "memory-cache", cacheable: true, statusCode: hit.StatusCode, headers: hit.Headers, body: hit.Body}, nil
		}

		// Force identity encoding on cacheable origin fetches so cached bytes are always
		// uncompressed and safe for any downstream client regardless of Accept-Encoding.
		fetchReq := r.Clone(r.Context())
		fetchReq.Header = cloneHeader(r.Header)
		fetchReq.Header.Set("Accept-Encoding", "identity")

		resp, usedUp, ferr := e.doUpstreamWithFailover(fetchReq, nil, cr, clientIP, isTLS)
		if ferr != nil {
			return nil, ferr
		}
		defer resp.Body.Close()

		maxBytes := int64(rule.MaxBodyKB) << 10
		if maxBytes <= 0 {
			maxBytes = 512 << 10
		}
		if resp.ContentLength > maxBytes {
			return nil, errTooLargeForCache
		}
		// Read up to maxBytes + 1 to detect oversize chunked responses without truncation
		lr := io.LimitReader(resp.Body, maxBytes+1)
		body, rerr := io.ReadAll(lr)
		if rerr != nil {
			return nil, rerr
		}
		if int64(len(body)) > maxBytes {
			return nil, errTooLargeForCache
		}

		hdrCopy := cloneHeader(resp.Header)
		canCache := resp.StatusCode == http.StatusOK &&
			resp.Header.Get("Set-Cookie") == "" &&
			detectCDNCache(resp.Header) != cdnStale // 防 CDN 假绿: never re-cache a CDN's stale copy
		if canCache && !rule.IgnoreOriginNoCache {
			cc := strings.ToLower(resp.Header.Get("Cache-Control"))
			if strings.Contains(cc, "no-store") || strings.Contains(cc, "private") || strings.Contains(cc, "no-cache") {
				canCache = false
			}
		}

		res := &sfResult{
			upstream:   usedUp,
			cacheable:  canCache,
			statusCode: resp.StatusCode,
			headers:    hdrCopy,
			body:       body,
		}
		if canCache {
			now := time.Now()
			crEntry := &CachedResponse{
				RouteID:    cr.cfg.ID,
				StatusCode: resp.StatusCode,
				Headers:    hdrCopy,
				Body:       body,
				StoredAt:   now,
				ExpiresAt:  now.Add(time.Duration(rule.TTLSeconds) * time.Second),
			}
			// Compress once per cache fill instead of once per hit.
			if responseCompressible(resp.StatusCode, hdrCopy, gs, int64(len(body))) {
				crEntry.GzBody = gzipBytes(body, gs.GzipCompLevel)
			}
			e.cache.Set(cacheKey, crEntry)
			res.resp = crEntry
		}
		return res, nil
	})

	if err != nil {
		if errors.Is(err, errTooLargeForCache) {
			// Fall back cleanly to streaming proxy so oversized responses are NEVER truncated
			e.serveDynamic(w, r, cr, rc, gs, clientIP, isTLS, start)
			return
		}
		rc.errors5xx.Add(1)
		e.finishSimple(w, r, cr, rc, clientIP, http.StatusBadGateway, "MISS", err.Error(), start)
		return
	}

	res := val.(*sfResult)
	logCacheStatus := "MISS"
	var bytesOut int64
	if res.resp != nil {
		bytesOut = writeCachedResponse(w, r, res.resp, cr, gs, "MISS")
	} else {
		logCacheStatus = "BYPASS"
		applyResponseHeaders(w.Header(), res.headers, cr, gs)
		w.Header().Set("X-Relay-Cache", "BYPASS")
		bytesOut = writeBufferedBody(w, r, res.statusCode, res.body, nil, gs)
	}
	lat := time.Since(start)
	e.bytesOut.Add(bytesOut)
	e.recordStatus(res.statusCode, lat)
	rc.totalLatMs.Add(lat.Milliseconds())
	if res.statusCode >= 500 {
		rc.errors5xx.Add(1)
	}
	e.appendLog(model.AccessLogEntry{
		Time:        start,
		RouteID:     cr.cfg.ID,
		RouteName:   cr.cfg.Name,
		ClientIP:    clientIP,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.RequestURI(),
		Status:      res.statusCode,
		LatencyMs:   lat.Milliseconds(),
		BytesOut:    bytesOut,
		CacheStatus: logCacheStatus,
		Upstream:    res.upstream,
		UserAgent:   r.UserAgent(),
	})
}

func (e *Engine) serveDynamic(
	w http.ResponseWriter,
	r *http.Request,
	cr *compiledRoute,
	rc *routeCounters,
	gs model.GlobalSettings,
	clientIP string,
	isTLS bool,
	start time.Time,
) {
	// Buffer small JSON/form bodies so POST/PUT can also failover cleanly on 502/503/504 or connect error
	var bodyBuf []byte
	totalUpstreams := len(cr.primaries) + len(cr.backups)
	if r.Body != nil && r.Body != http.NoBody && cr.cfg.RetryCount > 0 && totalUpstreams > 1 &&
		r.ContentLength <= maxRetryableBodyBytes {
		if b, err := io.ReadAll(io.LimitReader(r.Body, maxRetryableBodyBytes+1)); err == nil {
			if int64(len(b)) <= maxRetryableBodyBytes {
				bodyBuf = b
			} else {
				// Put back unbuffered stream
				r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), r.Body))
			}
		}
	}

	resp, usedUp, err := e.doUpstreamWithFailover(r, bodyBuf, cr, clientIP, isTLS)
	if err != nil {
		status := http.StatusBadGateway
		if isTimeoutErr(err) {
			status = http.StatusGatewayTimeout
		}
		rc.errors5xx.Add(1)
		e.finishSimple(w, r, cr, rc, clientIP, status, "BYPASS", err.Error(), start)
		return
	}
	defer resp.Body.Close()

	applyResponseHeaders(w.Header(), resp.Header, cr, gs)
	w.Header().Set("X-Relay-Cache", "BYPASS")

	// Client API gzip for uncompressed origin responses (gzip_types / gzip_min_length / gzip_vary).
	var gzw *gzipResponseWriter
	if responseCompressible(resp.StatusCode, w.Header(), gs, resp.ContentLength) {
		addVaryAcceptEncoding(w.Header())
		if r.Method != http.MethodHead && clientAcceptsGzip(r) {
			markGzipped(w.Header())
			gzw = newGzipResponseWriter(w, gs.GzipCompLevel)
		}
	}
	w.WriteHeader(resp.StatusCode)

	var written int64
	if r.Method != http.MethodHead {
		var dst io.Writer = w
		var flusher http.Flusher
		flusher, _ = w.(http.Flusher)
		if gzw != nil {
			dst, flusher = gzw, gzw
		}
		// Stream SSE/chunked responses with immediate flush if content-type is text/event-stream
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
			written = copyWithFlush(dst, flusher, resp.Body)
		} else {
			written, _ = io.Copy(dst, resp.Body)
		}
		if gzw != nil {
			written = gzw.Close()
		}
	}

	lat := time.Since(start)
	e.bytesOut.Add(written)
	e.recordStatus(resp.StatusCode, lat)
	rc.totalLatMs.Add(lat.Milliseconds())
	if resp.StatusCode >= 500 {
		rc.errors5xx.Add(1)
	}
	e.appendLog(model.AccessLogEntry{
		Time:        start,
		RouteID:     cr.cfg.ID,
		RouteName:   cr.cfg.Name,
		ClientIP:    clientIP,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.RequestURI(),
		Status:      resp.StatusCode,
		LatencyMs:   lat.Milliseconds(),
		BytesOut:    written,
		CacheStatus: "BYPASS",
		Upstream:    usedUp,
		UserAgent:   r.UserAgent(),
	})
}

func (e *Engine) serveWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	cr *compiledRoute,
	rc *routeCounters,
	gs model.GlobalSettings,
	clientIP string,
	isTLS bool,
	start time.Time,
) {
	candidates := e.orderedUpstreams(cr)
	if len(candidates) == 0 {
		e.finishSimple(w, r, cr, rc, clientIP, http.StatusBadGateway, "BYPASS", "no upstream available", start)
		return
	}
	up := candidates[0]
	rp := &httputil.ReverseProxy{
		Transport: up.transport,
		Director: func(req *http.Request) {
			e.prepareUpstreamRequest(req, r, up, cr, clientIP, isTLS)
		},
		ModifyResponse: func(resp *http.Response) error {
			for _, h := range cr.cfg.RespHeadersStrip {
				resp.Header.Del(h)
			}
			if gs.HideServerBanner {
				resp.Header.Del("Server")
				resp.Header.Del("X-Powered-By")
			}
			for k, v := range cr.cfg.RespHeadersSet {
				resp.Header.Set(k, v)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			rc.errors5xx.Add(1)
			http.Error(rw, "Bad Gateway", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
	lat := time.Since(start)
	e.recordStatus(http.StatusSwitchingProtocols, lat)
	e.appendLog(model.AccessLogEntry{
		Time:        start,
		RouteID:     cr.cfg.ID,
		RouteName:   cr.cfg.Name,
		ClientIP:    clientIP,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.RequestURI(),
		Status:      http.StatusSwitchingProtocols,
		LatencyMs:   lat.Milliseconds(),
		CacheStatus: "WS",
		Upstream:    up.cfg.URL,
		UserAgent:   r.UserAgent(),
	})
}

func (e *Engine) doUpstreamWithFailover(
	origReq *http.Request,
	bodyBuf []byte,
	cr *compiledRoute,
	clientIP string,
	isTLS bool,
) (*http.Response, string, error) {
	candidates := e.orderedUpstreams(cr)
	if len(candidates) == 0 {
		return nil, "", errors.New("no enabled upstream configured")
	}

	maxAttempts := 1 + cr.cfg.RetryCount
	if maxAttempts > len(candidates) {
		maxAttempts = len(candidates)
	}
	canRetryMethod := isIdempotentMethod(origReq.Method) ||
		bodyBuf != nil ||
		cr.cfg.RetryPostOnConnErr
	if !canRetryMethod {
		maxAttempts = 1
	}

	var lastResp *http.Response
	var lastErr error
	var lastUp string

	for attempt := 0; attempt < maxAttempts; attempt++ {
		up := candidates[attempt]
		lastUp = up.cfg.URL

		var bodyReader io.Reader
		if bodyBuf != nil {
			bodyReader = bytes.NewReader(bodyBuf)
		} else if attempt == 0 {
			bodyReader = origReq.Body
		}

		// 超时优化: when another upstream can still be tried, cap how long this attempt may
		// wait for response headers so failover happens before the client gives up.
		attemptCtx := origReq.Context()
		var guard *headerTimeoutGuard
		if attempt+1 < maxAttempts && (isIdempotentMethod(origReq.Method) || bodyBuf != nil) {
			attemptCtx, guard = newHeaderTimeoutGuard(origReq.Context(), failoverHeaderTimeout(cr.cfg))
		}

		outReq, err := http.NewRequestWithContext(attemptCtx, origReq.Method, up.parsedURL.String(), bodyReader)
		if err != nil {
			guard.abort()
			lastErr = err
			continue
		}
		if bodyBuf != nil {
			outReq.ContentLength = int64(len(bodyBuf))
		} else if attempt == 0 {
			outReq.ContentLength = origReq.ContentLength
		}
		e.prepareUpstreamRequest(outReq, origReq, up, cr, clientIP, isTLS)

		t0 := time.Now()
		resp, err := up.transport.RoundTrip(outReq)
		latMs := time.Since(t0).Milliseconds()
		resp, err = guard.finish(resp, err)

		if err != nil {
			e.markUpstreamFailure(up.key, 0, err.Error())
			lastErr = err
			if origReq.Context().Err() != nil {
				break
			}
			// If we couldn't replay body, stop after attempt 0 unless body was empty
			if bodyBuf == nil && origReq.ContentLength > 0 && !isIdempotentMethod(origReq.Method) {
				break
			}
			continue
		}

		if resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout {
			e.markUpstreamFailure(up.key, resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode))
			if attempt+1 < maxAttempts && (isIdempotentMethod(origReq.Method) || bodyBuf != nil) {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				lastResp = nil
				lastErr = fmt.Errorf("upstream %s returned HTTP %d", up.cfg.URL, resp.StatusCode)
				continue
			}
			return resp, up.cfg.URL, nil
		}

		switch detectCDNCache(resp.Header) {
		case cdnStale:
			// CDN is masking a dead origin with stale content: count it as an upstream failure
			// (circuit breaker), try the next upstream when possible, otherwise deliver it.
			e.markUpstreamFailure(up.key, resp.StatusCode, fmt.Sprintf("HTTP %d CDN STALE（源站疑似不可达，防 CDN 假绿）", resp.StatusCode))
			if attempt+1 < maxAttempts && (isIdempotentMethod(origReq.Method) || bodyBuf != nil) {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("upstream %s served CDN STALE content", up.cfg.URL)
				continue
			}
		case cdnHit:
			// Served from CDN cache without reaching the origin: not proof of health.
		default:
			e.markUpstreamSuccess(up.key, resp.StatusCode, latMs, true)
		}
		return resp, up.cfg.URL, nil
	}

	if lastResp != nil {
		return lastResp, lastUp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all upstreams failed")
	}
	return nil, lastUp, lastErr
}

func (e *Engine) prepareUpstreamRequest(
	outReq *http.Request,
	origReq *http.Request,
	up *compiledUpstream,
	cr *compiledRoute,
	clientIP string,
	isTLS bool,
) {
	// Copy headers skipping hop-by-hop headers
	outReq.Header = cloneHeader(origReq.Header)
	removeHopByHopHeaders(outReq.Header, isWebSocketRequest(origReq))

	// Compute forwarded path (supporting StripPrefix + upstream base path)
	reqPath := origReq.URL.Path
	if cr.cfg.StripPrefix && cr.cfg.PathPrefix != "/" && strings.HasPrefix(reqPath, cr.cfg.PathPrefix) {
		reqPath = strings.TrimPrefix(reqPath, cr.cfg.PathPrefix)
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
	}
	targetPath := singleJoiningSlash(up.parsedURL.Path, reqPath)
	outReq.URL = &url.URL{
		Scheme:   up.parsedURL.Scheme,
		Host:     up.parsedURL.Host,
		Path:     targetPath,
		RawQuery: origReq.URL.RawQuery,
	}

	// Host header resolution: explicit upstream HostHeader > PreserveHost > upstream URL host
	if strings.TrimSpace(up.cfg.HostHeader) != "" {
		outReq.Host = up.cfg.HostHeader
	} else if cr.cfg.PreserveHost && origReq.Host != "" {
		outReq.Host = origReq.Host
	} else {
		outReq.Host = up.parsedURL.Host
	}

	// Real client IP forwarding
	if clientIP != "" {
		outReq.Header.Set("X-Real-IP", clientIP)
		if prior := origReq.Header.Get("X-Forwarded-For"); prior != "" && cr.cfg.RealIPHeader != "" {
			outReq.Header.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			outReq.Header.Set("X-Forwarded-For", clientIP)
		}
	}
	proto := "http"
	if isTLS || strings.EqualFold(origReq.Header.Get("X-Forwarded-Proto"), "https") {
		proto = "https"
	}
	outReq.Header.Set("X-Forwarded-Proto", proto)

	// Custom upstream request headers
	for k, v := range cr.cfg.ReqHeadersSet {
		if strings.TrimSpace(k) != "" {
			outReq.Header.Set(k, v)
		}
	}
}

func (e *Engine) orderedUpstreams(cr *compiledRoute) []*compiledUpstream {
	now := time.Now()
	filterHealthy := func(list []*compiledUpstream) (okList, openList []*compiledUpstream) {
		for _, u := range list {
			if e.isCircuitOpen(u.key, now) {
				openList = append(openList, u)
			} else {
				okList = append(okList, u)
			}
		}
		return okList, openList
	}

	primOK, primOpen := filterHealthy(cr.primaries)
	bakOK, bakOpen := filterHealthy(cr.backups)

	switch cr.cfg.LoadBalance {
	case "round_robin":
		if len(primOK) > 1 {
			idx := int(cr.rrCounter.Add(1)-1) % len(primOK)
			primOK = append(append([]*compiledUpstream{}, primOK[idx:]...), primOK[:idx]...)
		}
	case "lowest_latency":
		sort.SliceStable(primOK, func(i, j int) bool {
			return e.upstreamLatency(primOK[i].key) < e.upstreamLatency(primOK[j].key)
		})
	}

	out := make([]*compiledUpstream, 0, len(cr.primaries)+len(cr.backups))
	out = append(out, primOK...)
	out = append(out, bakOK...)
	out = append(out, primOpen...)
	out = append(out, bakOpen...)
	return out
}

// --- Active Health Probing ---

func (e *Engine) healthLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case now := <-ticker.C:
			e.runHealthCheckTick(now)
		}
	}
}

func (e *Engine) runHealthCheckTick(now time.Time) {
	snap := e.snap.Load()
	if snap == nil || snap.settings.ProxyPaused {
		return
	}

	var wg sync.WaitGroup
	for _, cr := range snap.routes {
		if strings.TrimSpace(cr.cfg.HealthCheckPath) == "" {
			continue
		}
		all := append(append([]*compiledUpstream{}, cr.primaries...), cr.backups...)
		for _, up := range all {
			if !e.shouldProbeUpstream(cr, up, now) {
				continue
			}
			st := e.ensureHealthState(cr.cfg.ID, up.cfg.URL, up.key)
			if !st.probing.CompareAndSwap(false, true) {
				continue
			}
			wg.Add(1)
			go func(route *compiledRoute, upstream *compiledUpstream, state *upstreamHealthState) {
				defer wg.Done()
				defer state.probing.Store(false)
				e.probeCompiledUpstream(route, upstream, now)
			}(cr, up, st)
		}
	}
	wg.Wait()
}

func (e *Engine) shouldProbeUpstream(cr *compiledRoute, up *compiledUpstream, now time.Time) bool {
	checkPath := strings.TrimSpace(cr.cfg.HealthCheckPath)
	if checkPath == "" {
		return false
	}
	nowUTC := now.UTC()

	interval := time.Duration(cr.cfg.HealthIntervalSec) * time.Second
	if interval <= 0 {
		interval = time.Duration(defaultHealthIntervalSec) * time.Second
	}
	if interval < minHealthInterval {
		interval = minHealthInterval
	}

	routeLastTraffic := e.routeLastTraffic(cr.cfg.ID)
	st := e.ensureHealthState(cr.cfg.ID, up.cfg.URL, up.key)
	st.mu.RLock()
	healthy := st.healthy
	failStreak := st.failStreak
	circuitOpen := !st.circuitUntil.IsZero() && nowUTC.Before(st.circuitUntil)
	lastTraffic := st.lastTrafficAt
	lastProbe := st.lastProbeAt
	lastChecked := st.checkedAt
	st.mu.RUnlock()

	// Unhealthy / degraded upstream: actively probe at configured interval to detect recovery
	// while the route has had traffic within the recovery window.
	if !healthy || failStreak > 0 || circuitOpen {
		recoveryWindow := routeRecoveryProbeWindow
		if interval*5 > recoveryWindow {
			recoveryWindow = interval * 5
		}
		if routeLastTraffic.IsZero() || nowUTC.Sub(routeLastTraffic) > recoveryWindow {
			return false
		}
		lastAttempt := lastProbe
		if lastChecked.After(lastAttempt) {
			lastAttempt = lastChecked
		}
		if !lastAttempt.IsZero() && nowUTC.Sub(lastAttempt) < interval {
			return false
		}
		return true
	}

	// Healthy upstream checks: avoid redundant synthetic origin requests!
	// 1) Single-upstream routes have nothing to fail over to or balance against; passive checks suffice.
	if len(cr.primaries)+len(cr.backups) <= 1 {
		return false
	}
	// 2) In failover mode, do not hammer backup upstreams while a primary upstream is healthy.
	if up.cfg.Backup && cr.cfg.LoadBalance == "failover" && e.hasHealthyPrimary(cr, nowUTC) {
		return false
	}

	effectiveInterval := interval
	if cacheTTL := routeCacheTTLForPath(cr, checkPath); cacheTTL > 0 {
		if cacheWindow := cacheTTL + 5*time.Second; cacheWindow > effectiveInterval {
			effectiveInterval = cacheWindow
		}
	}

	// 3) Skip probing healthy routes when idle (no recent client traffic at all).
	if routeLastTraffic.IsZero() || nowUTC.Sub(routeLastTraffic) >= effectiveInterval {
		return false
	}
	// 4) Skip probing when real upstream traffic already proved this upstream healthy.
	if !lastTraffic.IsZero() && nowUTC.Sub(lastTraffic) < effectiveInterval {
		return false
	}
	// 5) Respect probe interval between consecutive probes.
	if !lastProbe.IsZero() && nowUTC.Sub(lastProbe) < effectiveInterval {
		return false
	}
	return true
}

func (e *Engine) routeLastTraffic(routeID int64) time.Time {
	e.routeStatsMu.RLock()
	rc := e.routeStats[routeID]
	e.routeStatsMu.RUnlock()
	if rc == nil {
		return time.Time{}
	}
	ns := rc.lastTrafficUnixNano.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

func (e *Engine) hasHealthyPrimary(cr *compiledRoute, now time.Time) bool {
	if len(cr.primaries) == 0 {
		return false
	}
	for _, up := range cr.primaries {
		e.healthMu.RLock()
		st := e.health[up.key]
		e.healthMu.RUnlock()
		if st == nil {
			return true
		}
		st.mu.RLock()
		ok := st.healthy && st.failStreak == 0 && (st.circuitUntil.IsZero() || !now.Before(st.circuitUntil))
		st.mu.RUnlock()
		if ok {
			return true
		}
	}
	return false
}

func routeCacheTTLForPath(cr *compiledRoute, checkPath string) time.Duration {
	if checkPath == "" {
		return 0
	}
	if !strings.HasPrefix(checkPath, "/") {
		checkPath = "/" + checkPath
	}
	for i := range cr.cfg.CacheRules {
		rule := &cr.cfg.CacheRules[i]
		if rule.PathPrefix == "" {
			continue
		}
		matched := false
		if rule.Exact {
			matched = checkPath == rule.PathPrefix
		} else {
			matched = strings.HasPrefix(checkPath, rule.PathPrefix)
		}
		if matched {
			if rule.TTLSeconds > 0 {
				return time.Duration(rule.TTLSeconds) * time.Second
			}
			return 0
		}
	}
	return 0
}

func (e *Engine) probeCompiledUpstream(cr *compiledRoute, up *compiledUpstream, now time.Time) {
	ctx, cancel := context.WithTimeout(e.stopCtx, probeTimeout(cr.cfg))
	res := e.probeWithTransport(ctx, cr.cfg, up.cfg, up.transport)
	cancel()

	st := e.ensureHealthState(cr.cfg.ID, up.cfg.URL, up.key)
	st.mu.Lock()
	st.lastProbeAt = now.UTC()
	st.mu.Unlock()

	e.applyProbeResult(up.key, res)
}

// applyProbeResult records a probe outcome. A probe answered from CDN cache (HIT) never
// reached the origin, so it is neither success nor failure (防 CDN 假绿).
func (e *Engine) applyProbeResult(key string, res model.UpstreamHealth) {
	switch {
	case res.Healthy && res.CDNCache == cdnHit.String():
		e.healthMu.RLock()
		st := e.health[key]
		e.healthMu.RUnlock()
		if st != nil {
			st.mu.Lock()
			st.lastError = res.LastError
			st.checkedAt = time.Now().UTC()
			st.mu.Unlock()
		}
	case res.Healthy:
		e.markUpstreamSuccess(key, res.StatusCode, res.LatencyMs, false)
	default:
		e.markUpstreamFailure(key, res.StatusCode, res.LastError)
	}
}

func (e *Engine) findCompiledUpstream(routeID int64, u model.Upstream) *compiledUpstream {
	snap := e.snap.Load()
	if snap == nil {
		return nil
	}
	targetURL := strings.TrimRight(strings.TrimSpace(u.URL), "/")
	for _, cr := range snap.routes {
		if cr.cfg.ID != routeID {
			continue
		}
		for _, up := range append(append([]*compiledUpstream{}, cr.primaries...), cr.backups...) {
			if up.cfg.URL == targetURL &&
				up.cfg.SNI == u.SNI &&
				up.cfg.HostHeader == u.HostHeader &&
				up.cfg.InsecureTLS == u.InsecureTLS &&
				up.cfg.UpstreamProxy == u.UpstreamProxy {
				return up
			}
		}
	}
	return nil
}

// ProbeRouteUpstream executes an on-demand probe for a saved route upstream,
// reusing its live connection pool when available and refreshing recorded health state.
func (e *Engine) ProbeRouteUpstream(ctx context.Context, r model.Route, u model.Upstream) model.UpstreamHealth {
	var res model.UpstreamHealth
	var key string
	if up := e.findCompiledUpstream(r.ID, u); up != nil {
		key = up.key
		res = e.probeWithTransport(ctx, r, u, up.transport)
	} else {
		res = e.ProbeSingle(ctx, r, u)
	}
	if key != "" {
		st := e.ensureHealthState(r.ID, u.URL, key)
		st.mu.Lock()
		st.lastProbeAt = time.Now().UTC()
		st.mu.Unlock()
		e.applyProbeResult(key, res)
	}
	return res
}

// ProbeSingle executes an ad-hoc upstream probe (used by Web UI "测试连通" button before saving).
func (e *Engine) ProbeSingle(ctx context.Context, r model.Route, u model.Upstream) model.UpstreamHealth {
	gs := e.snap.Load().settings
	tr := buildUpstreamTransport(r, u, gs)
	defer tr.CloseIdleConnections()
	return e.probeWithTransport(ctx, r, u, tr)
}

func (e *Engine) probeWithTransport(ctx context.Context, r model.Route, u model.Upstream, tr *http.Transport) model.UpstreamHealth {
	checkPath := strings.TrimSpace(r.HealthCheckPath)
	if checkPath == "" {
		checkPath = "/"
	}
	if !strings.HasPrefix(checkPath, "/") {
		checkPath = "/" + checkPath
	}
	target := withProbeCacheBuster(strings.TrimRight(u.URL, "/")+checkPath, time.Now())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return model.UpstreamHealth{
			RouteID:     r.ID,
			UpstreamURL: u.URL,
			Healthy:     false,
			LastError:   err.Error(),
			CheckedAt:   time.Now().UTC(),
		}
	}
	if strings.TrimSpace(u.HostHeader) != "" {
		req.Host = u.HostHeader
	}
	req.Header.Set("User-Agent", "acc-pro-relay-probe/1.0")
	for k, v := range r.ReqHeadersSet {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	// 防 CDN 假绿: ask every cache layer to go to the origin.
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")

	t0 := time.Now()
	resp, err := tr.RoundTrip(req)
	lat := time.Since(t0).Milliseconds()
	if err != nil {
		return model.UpstreamHealth{
			RouteID:     r.ID,
			UpstreamURL: u.URL,
			Healthy:     false,
			LatencyMs:   lat,
			LastError:   err.Error(),
			CheckedAt:   time.Now().UTC(),
		}
	}
	// Drain response body up to probeBodyDrainLimit so persistent keep-alive connections can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, probeBodyDrainLimit))
	_ = resp.Body.Close()

	healthy := resp.StatusCode >= 200 && resp.StatusCode < 500
	errMsg := ""
	if !healthy {
		errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	cdn := detectCDNCache(resp.Header)
	switch {
	case cdn == cdnStale:
		healthy = false
		errMsg = fmt.Sprintf("HTTP %d 但 CDN 返回陈旧缓存(STALE)，源站疑似不可达（防 CDN 假绿）", resp.StatusCode)
	case cdn == cdnHit && healthy:
		errMsg = "CDN 缓存命中(HIT)，未真正到达源站，本次探活不计为健康（防 CDN 假绿）"
	}
	return model.UpstreamHealth{
		RouteID:     r.ID,
		UpstreamURL: u.URL,
		Healthy:     healthy,
		LatencyMs:   lat,
		StatusCode:  resp.StatusCode,
		LastError:   errMsg,
		CDNCache:    cdn.String(),
		CheckedAt:   time.Now().UTC(),
	}
}

func (e *Engine) ensureHealthState(routeID int64, upURL, key string) *upstreamHealthState {
	e.healthMu.RLock()
	st, ok := e.health[key]
	e.healthMu.RUnlock()
	if ok {
		return st
	}
	e.healthMu.Lock()
	defer e.healthMu.Unlock()
	if st, ok = e.health[key]; ok {
		return st
	}
	st = &upstreamHealthState{
		routeID:     routeID,
		upstreamURL: upURL,
		healthy:     true,
		latencyMs:   0,
	}
	e.health[key] = st
	return st
}

func (e *Engine) markUpstreamSuccess(key string, statusCode int, latMs int64, fromTraffic bool) {
	e.healthMu.RLock()
	st := e.health[key]
	e.healthMu.RUnlock()
	if st == nil {
		return
	}
	now := time.Now().UTC()
	st.mu.Lock()
	st.healthy = true
	st.statusCode = statusCode
	st.latencyMs = latMs
	st.lastError = ""
	st.failStreak = 0
	st.circuitUntil = time.Time{}
	st.checkedAt = now
	if fromTraffic {
		st.lastTrafficAt = now
	}
	st.mu.Unlock()
}

func (e *Engine) markUpstreamFailure(key string, statusCode int, errMsg string) {
	e.healthMu.RLock()
	st := e.health[key]
	e.healthMu.RUnlock()
	if st == nil {
		return
	}
	now := time.Now().UTC()
	st.mu.Lock()
	st.healthy = false
	st.statusCode = statusCode
	st.lastError = errMsg
	st.failStreak++
	if st.failStreak >= circuitThreshold {
		st.circuitUntil = now.Add(circuitCooldown)
	}
	st.checkedAt = now
	st.mu.Unlock()
}

func (e *Engine) isCircuitOpen(key string, now time.Time) bool {
	e.healthMu.RLock()
	st := e.health[key]
	e.healthMu.RUnlock()
	if st == nil {
		return false
	}
	st.mu.RLock()
	open := !st.circuitUntil.IsZero() && now.Before(st.circuitUntil)
	st.mu.RUnlock()
	return open
}

func (e *Engine) upstreamLatency(key string) int64 {
	e.healthMu.RLock()
	st := e.health[key]
	e.healthMu.RUnlock()
	if st == nil {
		return 999999
	}
	st.mu.RLock()
	lat := st.latencyMs
	if !st.healthy {
		lat += 10000
	}
	st.mu.RUnlock()
	if lat <= 0 {
		return 100
	}
	return lat
}

// --- Metrics & Access Logs ---

func (e *Engine) getRouteCounters(routeID int64, name string) *routeCounters {
	e.routeStatsMu.RLock()
	rc := e.routeStats[routeID]
	e.routeStatsMu.RUnlock()
	if rc != nil {
		return rc
	}
	e.routeStatsMu.Lock()
	defer e.routeStatsMu.Unlock()
	if rc = e.routeStats[routeID]; rc != nil {
		return rc
	}
	rc = &routeCounters{routeID: routeID, routeName: name}
	e.routeStats[routeID] = rc
	return rc
}

func (e *Engine) recordQPS(unixSec int64) {
	idx := int(unixSec % 60)
	e.qpsMu.Lock()
	if e.qpsSec[idx] == unixSec {
		e.qpsCounts[idx]++
	} else {
		e.qpsSec[idx] = unixSec
		e.qpsCounts[idx] = 1
	}
	e.qpsMu.Unlock()
}

func (e *Engine) recordStatus(code int, lat time.Duration) {
	e.totalLatMs.Add(lat.Milliseconds())
	switch {
	case code >= 200 && code < 300:
		e.status2xx.Add(1)
	case code >= 300 && code < 400:
		e.status3xx.Add(1)
	case code >= 400 && code < 500:
		e.status4xx.Add(1)
	case code >= 500:
		e.status5xx.Add(1)
	}
}

func (e *Engine) finishSimple(
	w http.ResponseWriter,
	r *http.Request,
	cr *compiledRoute,
	rc *routeCounters,
	clientIP string,
	status int,
	cacheStatus string,
	errMsg string,
	start time.Time,
) {
	lat := time.Since(start)
	e.recordStatus(status, lat)
	rc.totalLatMs.Add(lat.Milliseconds())
	if status >= 500 || status == http.StatusTooManyRequests {
		// 防 CDN 假绿: a CDN in front of the relay must not cache relay-generated errors.
		setNoStore(w.Header())
	}
	http.Error(w, http.StatusText(status), status)
	e.appendLog(model.AccessLogEntry{
		Time:        start,
		RouteID:     cr.cfg.ID,
		RouteName:   cr.cfg.Name,
		ClientIP:    clientIP,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.RequestURI(),
		Status:      status,
		LatencyMs:   lat.Milliseconds(),
		CacheStatus: cacheStatus,
		UserAgent:   r.UserAgent(),
		Error:       errMsg,
	})
}

func (e *Engine) appendLog(entry model.AccessLogEntry) {
	// Update active client IP & top-path stats atomically with each finished request
	e.recordClientActivity(entry)
	e.recordPathActivity(entry)

	e.logMu.Lock()
	e.logNext++
	entry.ID = e.logNext
	if len(e.logBuf) >= e.logCap {
		copy(e.logBuf, e.logBuf[1:])
		e.logBuf[len(e.logBuf)-1] = entry
	} else {
		e.logBuf = append(e.logBuf, entry)
	}
	e.logMu.Unlock()
}

func (e *Engine) recordClientActivity(ent model.AccessLogEntry) {
	if ent.ClientIP == "" {
		return
	}
	now := ent.Time
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.ipStatsMu.Lock()
	defer e.ipStatsMu.Unlock()

	if time.Since(e.ipLastGC) > 5*time.Minute && len(e.ipStats) > 4000 {
		cutoff := now.Add(-60 * time.Minute)
		for k, v := range e.ipStats {
			if v.lastSeen.Before(cutoff) {
				delete(e.ipStats, k)
			}
		}
		e.ipLastGC = time.Now()
	}

	rec, ok := e.ipStats[ent.ClientIP]
	if !ok {
		rec = &clientIPRecord{
			ip:        ent.ClientIP,
			firstSeen: now,
		}
		e.ipStats[ent.ClientIP] = rec
	}
	rec.requests++
	rec.bytesOut += ent.BytesOut
	if ent.Status >= 400 && ent.Status < 500 {
		rec.err4xx++
	} else if ent.Status >= 500 {
		rec.err5xx++
	}
	if ent.CacheStatus == "HIT" {
		rec.cacheHits++
	}
	rec.lastPath = ent.Path
	rec.lastRouteName = ent.RouteName
	if ent.UserAgent != "" {
		rec.lastUA = ent.UserAgent
	}
	rec.lastSeen = now
}

func (e *Engine) recordPathActivity(ent model.AccessLogEntry) {
	p := ent.Path
	if idx := strings.IndexByte(p, '?'); idx > 0 {
		p = p[:idx]
	}
	if p == "" {
		p = "/"
	}
	e.pathStatsMu.Lock()
	defer e.pathStatsMu.Unlock()
	if len(e.pathStats) > 2000 {
		// Prevent unbounded cardinality from random scanner URLs
		if _, exists := e.pathStats[p]; !exists {
			return
		}
	}
	pc, ok := e.pathStats[p]
	if !ok {
		pc = &pathCounter{path: p}
		e.pathStats[p] = pc
	}
	pc.requests++
	pc.totalLatMs += ent.LatencyMs
	if ent.CacheStatus == "HIT" {
		pc.cacheHits++
	}
	if ent.Status >= 500 {
		pc.errors5xx++
	}
}

func (e *Engine) OnlineIPs(windowMinutes int, sortBy string, query string) ([]model.OnlineIPStat, int) {
	if windowMinutes <= 0 {
		windowMinutes = 60
	}
	now := time.Now().UTC()
	windowCutoff := now.Add(-time.Duration(windowMinutes) * time.Minute)
	onlineCutoff := now.Add(-5 * time.Minute)
	q := strings.ToLower(strings.TrimSpace(query))

	e.ipStatsMu.RLock()
	out := make([]model.OnlineIPStat, 0, len(e.ipStats))
	onlineCount := 0
	for _, rec := range e.ipStats {
		isOnline := rec.lastSeen.After(onlineCutoff)
		if isOnline {
			onlineCount++
		}
		if rec.lastSeen.Before(windowCutoff) {
			continue
		}
		geo := geoip.Lookup(rec.ip)
		if q != "" {
			hay := strings.ToLower(rec.ip + " " + geo + " " + rec.lastPath + " " + rec.lastRouteName + " " + rec.lastUA)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, model.OnlineIPStat{
			ClientIP:      rec.ip,
			Geo:           geo,
			Requests:      rec.requests,
			BytesOut:      rec.bytesOut,
			Err4xx:        rec.err4xx,
			Err5xx:        rec.err5xx,
			CacheHits:     rec.cacheHits,
			LastPath:      rec.lastPath,
			LastRouteName: rec.lastRouteName,
			LastUserAgent: rec.lastUA,
			FirstSeen:     rec.firstSeen,
			LastSeen:      rec.lastSeen,
			Online:        isOnline,
			Banned:        e.isGloballyBanned(rec.ip),
		})
	}
	e.ipStatsMu.RUnlock()

	if sortBy == "requests" {
		sort.Slice(out, func(i, j int) bool {
			if out[i].Requests != out[j].Requests {
				return out[i].Requests > out[j].Requests
			}
			return out[i].LastSeen.After(out[j].LastSeen)
		})
	} else {
		sort.Slice(out, func(i, j int) bool {
			return out[i].LastSeen.After(out[j].LastSeen)
		})
	}
	if len(out) > 200 {
		out = out[:200]
	}
	return out, onlineCount
}

func (e *Engine) TopPaths(limit int) []model.TopPathStat {
	if limit <= 0 {
		limit = 10
	}
	e.pathStatsMu.RLock()
	list := make([]model.TopPathStat, 0, len(e.pathStats))
	for _, pc := range e.pathStats {
		avg := 0.0
		if pc.requests > 0 {
			avg = float64(pc.totalLatMs) / float64(pc.requests)
		}
		list = append(list, model.TopPathStat{
			Path:      pc.path,
			Requests:  pc.requests,
			CacheHits: pc.cacheHits,
			Errors5xx: pc.errors5xx,
			AvgMs:     avg,
		})
	}
	e.pathStatsMu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Requests > list[j].Requests })
	if len(list) > limit {
		list = list[:limit]
	}
	return list
}

func (e *Engine) AccessLogs(limit int, routeID int64, statusClass string, method string, sinceMinutes int, query string) []model.AccessLogEntry {
	if limit <= 0 || limit > 1000 {
		limit = 150
	}
	q := strings.ToLower(strings.TrimSpace(query))
	mFilter := strings.ToUpper(strings.TrimSpace(method))
	var sinceCutoff time.Time
	if sinceMinutes > 0 {
		sinceCutoff = time.Now().UTC().Add(-time.Duration(sinceMinutes) * time.Minute)
	}
	e.logMu.RLock()
	defer e.logMu.RUnlock()

	out := make([]model.AccessLogEntry, 0, limit)
	for i := len(e.logBuf) - 1; i >= 0 && len(out) < limit; i-- {
		ent := e.logBuf[i]
		if !sinceCutoff.IsZero() && ent.Time.Before(sinceCutoff) {
			break
		}
		if routeID > 0 && ent.RouteID != routeID {
			continue
		}
		if mFilter != "" && mFilter != "ALL" && !strings.EqualFold(ent.Method, mFilter) {
			continue
		}
		if statusClass != "" && statusClass != "all" {
			switch statusClass {
			case "2xx":
				if ent.Status < 200 || ent.Status >= 300 {
					continue
				}
			case "3xx":
				if ent.Status < 300 || ent.Status >= 400 {
					continue
				}
			case "4xx":
				if ent.Status < 400 || ent.Status >= 500 {
					continue
				}
			case "5xx":
				if ent.Status < 500 {
					continue
				}
			case "hit":
				if ent.CacheStatus != "HIT" {
					continue
				}
			case "blocked":
				if ent.CacheStatus != "BLOCKED" && ent.CacheStatus != "RATELIMIT" {
					continue
				}
			}
		}
		ent.Geo = geoip.Lookup(ent.ClientIP)
		if q != "" {
			hay := strings.ToLower(ent.ClientIP + " " + ent.Geo + " " + ent.Host + " " + ent.Path + " " + ent.RouteName + " " + ent.Upstream + " " + ent.UserAgent + " " + ent.Error)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, ent)
	}
	return out
}

func (e *Engine) Metrics() model.MetricsSnapshot {
	snap := e.snap.Load()
	now := time.Now().UTC()
	nowSec := now.Unix()

	var qpsTotal int64
	qpsHist := make([]int64, 30)
	e.qpsMu.Lock()
	for i := 0; i < 60; i++ {
		age := nowSec - e.qpsSec[i]
		if age >= 0 && age < 60 {
			qpsTotal += e.qpsCounts[i]
			if age < 30 {
				qpsHist[29-int(age)] = e.qpsCounts[i]
			}
		}
	}
	e.qpsMu.Unlock()

	total := e.totalReqs.Load()
	avgLat := 0.0
	if total > 0 {
		avgLat = float64(e.totalLatMs.Load()) / float64(total)
	}

	hits := e.cacheHits.Load()
	misses := e.cacheMisses.Load()
	hitRate := 0.0
	if hits+misses > 0 {
		hitRate = float64(hits) * 100.0 / float64(hits+misses)
	}
	cEntries, cBytes := e.cache.Stats()

	rStats := make([]model.RouteStatSummary, 0)
	e.routeStatsMu.RLock()
	for _, rc := range e.routeStats {
		reqs := rc.requests.Load()
		avg := 0.0
		if reqs > 0 {
			avg = float64(rc.totalLatMs.Load()) / float64(reqs)
		}
		rStats = append(rStats, model.RouteStatSummary{
			RouteID:   rc.routeID,
			RouteName: rc.routeName,
			Requests:  reqs,
			Errors5xx: rc.errors5xx.Load(),
			CacheHits: rc.cacheHits.Load(),
			AvgMs:     avg,
		})
	}
	e.routeStatsMu.RUnlock()
	sort.Slice(rStats, func(i, j int) bool { return rStats[i].RouteID < rStats[j].RouteID })

	uhList := make([]model.UpstreamHealth, 0)
	nowLocal := time.Now()
	e.healthMu.RLock()
	for _, st := range e.health {
		st.mu.RLock()
		uhList = append(uhList, model.UpstreamHealth{
			RouteID:     st.routeID,
			UpstreamURL: st.upstreamURL,
			Healthy:     st.healthy,
			LatencyMs:   st.latencyMs,
			StatusCode:  st.statusCode,
			LastError:   st.lastError,
			FailStreak:  st.failStreak,
			CircuitOpen: !st.circuitUntil.IsZero() && nowLocal.Before(st.circuitUntil),
			CheckedAt:   st.checkedAt,
		})
		st.mu.RUnlock()
	}
	e.healthMu.RUnlock()
	sort.Slice(uhList, func(i, j int) bool {
		if uhList[i].RouteID != uhList[j].RouteID {
			return uhList[i].RouteID < uhList[j].RouteID
		}
		return uhList[i].UpstreamURL < uhList[j].UpstreamURL
	})

	recentOnline, onlineCount := e.OnlineIPs(15, "recent", "")
	if len(recentOnline) > 8 {
		recentOnline = recentOnline[:8]
	}
	e.banMu.RLock()
	bannedCount := len(e.banList)
	e.banMu.RUnlock()

	return model.MetricsSnapshot{
		UptimeSec:       int64(now.Sub(e.startedAt).Seconds()),
		StartedAt:       e.startedAt,
		ActiveConns:     e.activeConns.Load(),
		TotalRequests:   total,
		QPS1m:           float64(qpsTotal) / 60.0,
		QPSHistory:      qpsHist,
		Status2xx:       e.status2xx.Load(),
		Status3xx:       e.status3xx.Load(),
		Status4xx:       e.status4xx.Load(),
		Status5xx:       e.status5xx.Load(),
		BlockedCount:    e.blockedCount.Load(),
		RateLimited:     e.rateLimited.Load(),
		CacheHits:       hits,
		CacheMisses:     misses,
		CacheHitRate:    hitRate,
		CacheEntries:    cEntries,
		CacheBytes:      cBytes,
		BytesIn:         e.bytesIn.Load(),
		BytesOut:        e.bytesOut.Load(),
		AvgLatencyMs:    avgLat,
		ActiveRoutes:    len(snap.routes),
		TotalRoutes:     snap.totalAll,
		LoadedCerts:     e.tlsMgr.LoadedCount(),
		OnlineIPCount:   onlineCount,
		BannedIPCount:   bannedCount,
		ConfigVersion:   snap.version,
		RouteStats:      rStats,
		UpstreamHealth:  uhList,
		TopPaths:        e.TopPaths(10),
		RecentOnlineIPs: recentOnline,
	}
}

// --- Pure helpers ---

func matchRoute(routes []*compiledRoute, host, path string, boundPort int) *compiledRoute {
	var exactMatch *compiledRoute
	var wildMatch *compiledRoute
	var anyMatch *compiledRoute
	better := func(cur, cand *compiledRoute) *compiledRoute {
		if cur == nil || len(cand.cfg.PathPrefix) > len(cur.cfg.PathPrefix) {
			return cand
		}
		return cur
	}
	for _, cr := range routes {
		if cr.cfg.ListenPort != boundPort {
			continue
		}
		if cr.cfg.PathPrefix != "/" && !strings.HasPrefix(path, cr.cfg.PathPrefix) {
			continue
		}
		if _, ok := cr.domains[host]; ok {
			exactMatch = better(exactMatch, cr)
			continue
		}
		matchedWild := false
		for _, suffix := range cr.wildDomains {
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				wildMatch = better(wildMatch, cr)
				matchedWild = true
				break
			}
		}
		if !matchedWild && cr.matchAny {
			anyMatch = better(anyMatch, cr)
		}
	}
	if exactMatch != nil {
		return exactMatch
	}
	if wildMatch != nil {
		return wildMatch
	}
	return anyMatch
}

func matchCacheRule(r *http.Request, rules []model.CacheRule) *model.CacheRule {
	if len(rules) == 0 {
		return nil
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil
	}
	// Safety: NEVER serve or store cache for authenticated / session requests!
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		return nil
	}
	path := r.URL.Path
	for i := range rules {
		rule := &rules[i]
		if rule.PathPrefix == "" {
			continue
		}
		if rule.Exact {
			if path == rule.PathPrefix {
				return rule
			}
		} else if strings.HasPrefix(path, rule.PathPrefix) {
			return rule
		}
	}
	return nil
}

func isPathBlocked(path string, blocked []string) bool {
	for _, p := range blocked {
		p = strings.TrimSpace(p)
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func isPathAllowed(path string, allowed []string) bool {
	for _, p := range allowed {
		p = strings.TrimSpace(p)
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func writeCachedResponse(w http.ResponseWriter, r *http.Request, hit *CachedResponse, cr *compiledRoute, gs model.GlobalSettings, cacheStatus string) int64 {
	applyResponseHeaders(w.Header(), hit.Headers, cr, gs)
	w.Header().Set("X-Relay-Cache", cacheStatus)
	age := int(time.Since(hit.StoredAt).Seconds())
	if age < 0 {
		age = 0
	}
	w.Header().Set("Age", strconv.Itoa(age))
	return writeBufferedBody(w, r, hit.StatusCode, hit.Body, hit.GzBody, gs)
}

// writeBufferedBody writes a fully buffered body, gzip-compressing it for clients that
// accept gzip when the response is eligible (gzip_types / gzip_min_length). gzBody may
// carry a pre-compressed copy. Returns the number of body bytes sent to the client.
func writeBufferedBody(w http.ResponseWriter, r *http.Request, status int, body, gzBody []byte, gs model.GlobalSettings) int64 {
	h := w.Header()
	out := body
	if responseCompressible(status, h, gs, int64(len(body))) {
		addVaryAcceptEncoding(h)
		if clientAcceptsGzip(r) {
			if gzBody == nil {
				gzBody = gzipBytes(body, gs.GzipCompLevel)
			}
			markGzipped(h)
			out = gzBody
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return 0
	}
	n, _ := w.Write(out)
	return int64(n)
}

func applyResponseHeaders(dst, src http.Header, cr *compiledRoute, gs model.GlobalSettings) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		dst[k] = append([]string(nil), vals...)
	}
	if gs.HideServerBanner {
		dst.Del("Server")
		dst.Del("X-Powered-By")
	}
	for _, strip := range cr.cfg.RespHeadersStrip {
		if strings.TrimSpace(strip) != "" {
			dst.Del(strip)
		}
	}
	for k, v := range cr.cfg.RespHeadersSet {
		if strings.TrimSpace(k) != "" {
			dst.Set(k, v)
		}
	}
}

func extractClientIP(r *http.Request, trustedHeader string) string {
	if h := strings.TrimSpace(trustedHeader); h != "" {
		if raw := strings.TrimSpace(r.Header.Get(h)); raw != "" {
			if idx := strings.IndexByte(raw, ','); idx > 0 {
				raw = strings.TrimSpace(raw[:idx])
			}
			if ip := net.ParseIP(raw); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func isIdempotentMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func cloneHeader(h http.Header) http.Header {
	dst := make(http.Header, len(h))
	for k, v := range h {
		dst[k] = append([]string(nil), v...)
	}
	return dst
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func removeHopByHopHeaders(h http.Header, keepUpgrade bool) {
	for _, f := range h["Connection"] {
		for _, sf := range strings.Split(f, ",") {
			if sf = strings.TrimSpace(sf); sf != "" && (!keepUpgrade || !strings.EqualFold(sf, "upgrade")) {
				h.Del(sf)
			}
		}
	}
	for k := range h {
		if isHopByHop(k) && (!keepUpgrade || (!strings.EqualFold(k, "Upgrade") && !strings.EqualFold(k, "Connection"))) {
			h.Del(k)
		}
	}
}

func copyWithFlush(w io.Writer, flusher http.Flusher, src io.Reader) int64 {
	buf := make([]byte, 16*1024)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			wn, _ := w.Write(buf[:n])
			total += int64(wn)
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	return total
}
