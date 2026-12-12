package model

import "time"

type Upstream struct {
	URL           string `json:"url"`                      // e.g. "https://158.178.232.1" or "http://127.0.0.1:8080"
	Weight        int    `json:"weight"`                   // >=1, higher priority/weight
	Backup        bool   `json:"backup"`                   // only used when primary upstreams fail
	SNI           string `json:"sni,omitempty"`            // TLS ServerName override (critical for IP origin!)
	HostHeader    string `json:"host_header,omitempty"`    // Upstream Host header override
	InsecureTLS   bool   `json:"insecure_tls,omitempty"`   // Skip TLS verify for self-signed/IP origin
	UpstreamProxy string `json:"upstream_proxy,omitempty"` // Optional socks5:// or http:// relay hop
	Enabled       bool   `json:"enabled"`
}

type CacheRule struct {
	PathPrefix          string `json:"path_prefix"`           // Exact or prefix path, e.g. "/9f3k2m/g0c"
	Exact               bool   `json:"exact"`                 // true = exact match, false = prefix match
	TTLSeconds          int    `json:"ttl_seconds"`           // 0 = explicitly bypass cache (never cache!)
	IgnoreOriginNoCache bool   `json:"ignore_origin_nocache"` // Cache even if origin sends Cache-Control: no-cache
	MaxBodyKB           int    `json:"max_body_kb"`           // Max cacheable response size in KB (default 512)
}

type Route struct {
	ID                   int64             `json:"id"`
	Name                 string            `json:"name"`
	Enabled              bool              `json:"enabled"`
	Domains              []string          `json:"domains"`                 // Hostnames matched, e.g. ["cn-api.example.com", "*"]
	ListenPort           int               `json:"listen_port"`             // Optional dedicated listen port (0 = use global HTTP/HTTPS listeners)
	PathPrefix           string            `json:"path_prefix"`             // Optional route path prefix filter (default "/")
	StripPrefix          bool              `json:"strip_prefix"`            // Strip PathPrefix before forwarding
	ForceHTTPS           bool              `json:"force_https"`             // 301 HTTP->HTTPS on global HTTP listener
	Upstreams            []Upstream        `json:"upstreams"`               // Ordered / weighted upstream targets
	LoadBalance          string            `json:"load_balance"`            // "failover" | "round_robin" | "lowest_latency"
	HealthCheckPath      string            `json:"health_check_path"`       // e.g. "/9f3k2m/g0c" ("" disables active probe)
	HealthIntervalSec    int               `json:"health_interval_sec"`     // Default 300s (active probes skipped when idle or verified by real traffic)
	ConnectTimeoutSec    int               `json:"connect_timeout_sec"`     // Default 6s
	ResponseTimeoutSec   int               `json:"response_timeout_sec"`    // Default 25s
	RetryCount           int               `json:"retry_count"`             // Retries on 502/503/504/connect error (default 2)
	RetryPostOnConnErr   bool              `json:"retry_post_on_conn_err"`  // Retry POST when dial/TLS fails before sending body
	PreserveHost         bool              `json:"preserve_host"`           // Pass incoming Host when upstream HostHeader is empty
	RealIPHeader         string            `json:"real_ip_header"`          // Trust incoming real IP header (e.g. "X-Forwarded-For", "CF-Connecting-IP", "" = RemoteAddr)
	RateLimitRPM         int               `json:"rate_limit_rpm"`          // Per-IP requests per minute (0 = unlimited)
	RateLimitBurst       int               `json:"rate_limit_burst"`        // Token bucket burst (default 30)
	AllowedPaths         []string          `json:"allowed_paths"`           // If non-empty, ONLY these path prefixes are allowed (others -> 404/403)
	BlockedPaths         []string          `json:"blocked_paths"`           // Path prefixes blocked with 403
	IPWhitelist          []string          `json:"ip_whitelist"`            // Optional allowed IPs/CIDRs
	IPBlacklist          []string          `json:"ip_blacklist"`            // Blocked IPs/CIDRs
	CacheRules           []CacheRule       `json:"cache_rules"`             // Ordered cache rules (first match wins)
	ReqHeadersSet        map[string]string `json:"req_headers_set"`         // Extra upstream request headers
	RespHeadersSet       map[string]string `json:"resp_headers_set"`        // Extra client response headers
	RespHeadersStrip     []string          `json:"resp_headers_strip"`      // Response headers stripped (e.g. "Server", "X-Powered-By")
	WebSocketEnabled     bool              `json:"websocket_enabled"`       // Support Upgrade/WebSocket
	Note                 string            `json:"note"`
	CreatedAt            time.Time         `json:"created_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
}

type TLSCert struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Domains    []string  `json:"domains"`     // Parsed SANs / CN (supports wildcard *.example.com)
	CertPEM    string    `json:"cert_pem"`    // Fullchain PEM
	KeyPEM     string    `json:"key_pem"`     // Private key PEM (omitted in list API!)
	HasKey     bool      `json:"has_key"`
	NotAfter   time.Time `json:"not_after"`
	Issuer     string    `json:"issuer"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type GlobalSettings struct {
	SiteTitle            string `json:"site_title"`
	MaxIdleConnsPerHost  int    `json:"max_idle_conns_per_host"` // Default 256
	IdleConnTimeoutSec   int    `json:"idle_conn_timeout_sec"`   // Default 90
	CacheMaxEntries      int    `json:"cache_max_entries"`       // Default 2000
	CacheMaxMemoryMB     int    `json:"cache_max_memory_mb"`     // Default 64
	LogRingSize          int    `json:"log_ring_size"`           // Default 500
	DefaultBlockStatus   int    `json:"default_block_status"`    // 403 or 404
	EnableHTTP2Upstream  bool   `json:"enable_http2_upstream"`   // Default true
	HideServerBanner     bool   `json:"hide_server_banner"`      // Default true
	ProxyPaused          bool   `json:"proxy_paused"`            // Master switch: true = pause all public reverse proxy traffic

	// Client API gzip (mirrors nginx: gzip on; gzip_min_length 1k; gzip_comp_level 5; gzip_vary on; gzip_types ...)
	GzipEnabled   bool     `json:"gzip_enabled"`    // Default true
	GzipMinLength int      `json:"gzip_min_length"` // Bytes, default 1024
	GzipCompLevel int      `json:"gzip_comp_level"` // 1-9, default 5
	GzipTypes     []string `json:"gzip_types"`      // MIME types eligible for gzip
}

// DefaultGzipTypes is the default gzip_types list for client API responses.
var DefaultGzipTypes = []string{
	"text/plain", "text/css", "application/json", "application/javascript",
	"text/xml", "application/xml", "text/yaml", "application/x-yaml",
}

type SystemInfo struct {
	Version          string `json:"version"`
	GOOS             string `json:"goos"`
	GOARCH           string `json:"goarch"`
	ExpectedAsset    string `json:"expected_asset"`
	ExecPath         string `json:"exec_path"`
	DBPath           string `json:"db_path"`
	PID              int    `json:"pid"`
	IsRoot           bool   `json:"is_root"`
	SystemdAvailable bool   `json:"systemd_available"`
	SystemdInstalled bool   `json:"systemd_installed"`
	ServiceActive    bool   `json:"service_active"`
	AutostartEnabled bool   `json:"autostart_enabled"`
	ProxyPaused      bool   `json:"proxy_paused"`
	CanSelfUpdate    bool   `json:"can_self_update"`
	CanManageService bool   `json:"can_manage_service"`
	UptimeSec        int64  `json:"uptime_sec"`
}

func DefaultGlobalSettings() GlobalSettings {
	return GlobalSettings{
		SiteTitle:           "acc-pro 边缘反代控制台",
		MaxIdleConnsPerHost: 256,
		IdleConnTimeoutSec:  90,
		CacheMaxEntries:     2000,
		CacheMaxMemoryMB:    64,
		LogRingSize:         500,
		DefaultBlockStatus:  404,
		EnableHTTP2Upstream: true,
		HideServerBanner:    true,
		GzipEnabled:         true,
		GzipMinLength:       1024,
		GzipCompLevel:       5,
		GzipTypes:           append([]string(nil), DefaultGzipTypes...),
	}
}

type UpstreamHealth struct {
	RouteID      int64     `json:"route_id"`
	UpstreamURL  string    `json:"upstream_url"`
	Healthy      bool      `json:"healthy"`
	LatencyMs    int64     `json:"latency_ms"`
	StatusCode   int       `json:"status_code"`
	LastError    string    `json:"last_error,omitempty"`
	FailStreak   int       `json:"fail_streak"`
	CircuitOpen  bool      `json:"circuit_open"`
	CDNCache     string    `json:"cdn_cache,omitempty"` // "HIT" / "STALE" when a CDN answered the probe from cache
	CheckedAt    time.Time `json:"checked_at"`
}

type AccessLogEntry struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	RouteID     int64     `json:"route_id"`
	RouteName   string    `json:"route_name"`
	ClientIP    string    `json:"client_ip"`
	Geo         string    `json:"geo,omitempty"` // offline IP geolocation, filled at query time
	Method      string    `json:"method"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	Status      int       `json:"status"`
	LatencyMs   int64     `json:"latency_ms"`
	BytesOut    int64     `json:"bytes_out"`
	CacheStatus string    `json:"cache_status"` // HIT | MISS | BYPASS | BLOCKED | RATELIMIT
	Upstream    string    `json:"upstream"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Error       string    `json:"error,omitempty"`
}

type OnlineIPStat struct {
	ClientIP      string    `json:"client_ip"`
	Geo           string    `json:"geo,omitempty"`
	Requests      int64     `json:"requests"`
	BytesOut      int64     `json:"bytes_out"`
	Err4xx        int64     `json:"err_4xx"`
	Err5xx        int64     `json:"err_5xx"`
	CacheHits     int64     `json:"cache_hits"`
	LastPath      string    `json:"last_path"`
	LastRouteName string    `json:"last_route_name"`
	LastUserAgent string    `json:"last_user_agent"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	Online        bool      `json:"online"` // active within last 5 minutes
	Banned        bool      `json:"banned"`
}

type TopPathStat struct {
	Path      string  `json:"path"`
	Requests  int64   `json:"requests"`
	CacheHits int64   `json:"cache_hits"`
	Errors5xx int64   `json:"errors_5xx"`
	AvgMs     float64 `json:"avg_ms"`
}

type BannedIP struct {
	ID        int64      `json:"id"`
	IP        string     `json:"ip"`
	Geo       string     `json:"geo,omitempty"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type MetricsSnapshot struct {
	UptimeSec       int64             `json:"uptime_sec"`
	StartedAt       time.Time         `json:"started_at"`
	ActiveConns     int64             `json:"active_conns"`
	TotalRequests   int64              `json:"total_requests"`
	QPS1m           float64            `json:"qps_1m"`
	QPSHistory      []int64            `json:"qps_history"`
	Status2xx       int64              `json:"status_2xx"`
	Status3xx       int64              `json:"status_3xx"`
	Status4xx       int64              `json:"status_4xx"`
	Status5xx       int64              `json:"status_5xx"`
	BlockedCount    int64              `json:"blocked_count"`
	RateLimited     int64              `json:"rate_limited"`
	CacheHits       int64              `json:"cache_hits"`
	CacheMisses     int64              `json:"cache_misses"`
	CacheHitRate    float64            `json:"cache_hit_rate"`
	CacheEntries    int                `json:"cache_entries"`
	CacheBytes      int64              `json:"cache_bytes"`
	BytesIn         int64              `json:"bytes_in"`
	BytesOut        int64              `json:"bytes_out"`
	AvgLatencyMs    float64            `json:"avg_latency_ms"`
	ActiveRoutes    int                `json:"active_routes"`
	TotalRoutes     int                `json:"total_routes"`
	LoadedCerts     int                `json:"loaded_certs"`
	OnlineIPCount   int                `json:"online_ip_count"`
	BannedIPCount   int                `json:"banned_ip_count"`
	ConfigVersion   int64              `json:"config_version"`
	RouteStats      []RouteStatSummary `json:"route_stats"`
	UpstreamHealth  []UpstreamHealth   `json:"upstream_health"`
	TopPaths        []TopPathStat      `json:"top_paths"`
	RecentOnlineIPs []OnlineIPStat     `json:"recent_online_ips"`
}

type RouteStatSummary struct {
	RouteID   int64   `json:"route_id"`
	RouteName string  `json:"route_name"`
	Requests  int64   `json:"requests"`
	Errors5xx int64   `json:"errors_5xx"`
	CacheHits int64   `json:"cache_hits"`
	AvgMs     float64 `json:"avg_ms"`
}

type ExportBundle struct {
	ExportedAt time.Time      `json:"exported_at"`
	Version    string         `json:"version"`
	Settings   GlobalSettings `json:"settings"`
	Routes     []Route        `json:"routes"`
	Certs      []TLSCert      `json:"certs,omitempty"`
}
