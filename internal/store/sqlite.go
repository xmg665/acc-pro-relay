package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"

	"github.com/xmg665/acc-pro-relay/internal/config"
	"github.com/xmg665/acc-pro-relay/internal/model"
)

var ErrNotFound = errors.New("not found")

type AdminUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

type Store struct {
	db *sql.DB
}

func Open(dbPath string, cfg config.Config) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}

	dsn := dbPath
	if dsn != ":memory:" && !strings.Contains(dsn, "?") {
		dsn = dsn + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	for _, p := range []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("pragma %s: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := s.seed(cfg); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS admins (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	admin_id INTEGER NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	FOREIGN KEY(admin_id) REFERENCES admins(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS routes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	config_json TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tls_certs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	domains_json TEXT NOT NULL DEFAULT '[]',
	cert_pem TEXT NOT NULL,
	key_pem TEXT NOT NULL,
	not_after TEXT NOT NULL DEFAULT '',
	issuer TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS banned_ips (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ip TEXT NOT NULL UNIQUE,
	reason TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) seed(cfg config.Config) error {
	var cnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&cnt); err != nil {
		return err
	}
	if cnt == 0 {
		user := strings.TrimSpace(cfg.AdminUser)
		if user == "" {
			user = "admin"
		}
		pass := cfg.AdminPassword
		if pass == "" {
			pass = "Admin@123456"
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		now := formatTime(time.Now().UTC())
		if _, err := s.db.Exec(
			`INSERT INTO admins (username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)`,
			user, string(hash), now, now,
		); err != nil {
			return err
		}
	}

	var sCnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = 'global'`).Scan(&sCnt); err != nil {
		return err
	}
	if sCnt == 0 {
		if err := s.SaveSettings(model.DefaultGlobalSettings()); err != nil {
			return err
		}
	}
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func hashToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- Auth ---

func (s *Store) AuthenticateAdmin(username, password string) (*AdminUser, error) {
	var u AdminUser
	var hash string
	err := s.db.QueryRow(
		`SELECT id, username, password_hash FROM admins WHERE username = ?`,
		strings.TrimSpace(username),
	).Scan(&u.ID, &u.Username, &hash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, ErrNotFound
	}
	return &u, nil
}

func (s *Store) CreateSession(adminID int64, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	raw := hex.EncodeToString(b)
	now := time.Now().UTC()
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, formatTime(now))
	_, err := s.db.Exec(
		`INSERT INTO sessions (admin_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		adminID, hashToken(raw), formatTime(now.Add(ttl)), formatTime(now),
	)
	if err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Store) GetAdminBySession(rawToken string) (*AdminUser, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, ErrNotFound
	}
	var u AdminUser
	var expStr string
	err := s.db.QueryRow(
		`SELECT a.id, a.username, s.expires_at
		 FROM sessions s JOIN admins a ON a.id = s.admin_id
		 WHERE s.token_hash = ?`,
		hashToken(rawToken),
	).Scan(&u.ID, &u.Username, &expStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if time.Now().UTC().After(parseTime(expStr)) {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(rawToken))
		return nil, ErrNotFound
	}
	return &u, nil
}

func (s *Store) DeleteSession(rawToken string) {
	if strings.TrimSpace(rawToken) == "" {
		return
	}
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(rawToken))
}

func (s *Store) UpdateAdminPassword(adminID int64, oldPassword, newPassword string) error {
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM admins WHERE id = ?`, adminID).Scan(&hash); err != nil {
		return err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPassword)); err != nil {
		return errors.New("当前密码错误")
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ?`,
		string(newHash), formatTime(time.Now().UTC()), adminID,
	)
	return err
}

// --- Settings ---

func (s *Store) GetSettings() (model.GlobalSettings, error) {
	def := model.DefaultGlobalSettings()
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'global'`).Scan(&val)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return def, nil
		}
		return def, err
	}
	if err := json.Unmarshal([]byte(val), &def); err != nil {
		return model.DefaultGlobalSettings(), nil
	}
	normalizeSettings(&def)
	return def, nil
}

func (s *Store) SaveSettings(gs model.GlobalSettings) error {
	normalizeSettings(&gs)
	b, err := json.Marshal(gs)
	if err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	_, err = s.db.Exec(
		`INSERT INTO settings (key, value, updated_at) VALUES ('global', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		string(b), now,
	)
	return err
}

func normalizeSettings(gs *model.GlobalSettings) {
	if strings.TrimSpace(gs.SiteTitle) == "" {
		gs.SiteTitle = "acc-pro 边缘反代控制台"
	}
	if gs.MaxIdleConnsPerHost < 16 {
		gs.MaxIdleConnsPerHost = 256
	}
	if gs.MaxIdleConnsPerHost > 4096 {
		gs.MaxIdleConnsPerHost = 4096
	}
	if gs.IdleConnTimeoutSec < 10 {
		gs.IdleConnTimeoutSec = 90
	}
	if gs.CacheMaxEntries < 100 {
		gs.CacheMaxEntries = 2000
	}
	if gs.CacheMaxMemoryMB < 8 {
		gs.CacheMaxMemoryMB = 64
	}
	if gs.LogRingSize < 50 {
		gs.LogRingSize = 500
	}
	if gs.LogRingSize > 5000 {
		gs.LogRingSize = 5000
	}
	if gs.DefaultBlockStatus != 403 && gs.DefaultBlockStatus != 404 {
		gs.DefaultBlockStatus = 404
	}
	if gs.GzipMinLength < 0 {
		gs.GzipMinLength = 1024
	}
	if gs.GzipCompLevel < 1 || gs.GzipCompLevel > 9 {
		gs.GzipCompLevel = 5
	}
	types := make([]string, 0, len(gs.GzipTypes))
	seen := map[string]bool{}
	for _, t := range gs.GzipTypes {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			types = append(types, t)
		}
	}
	if len(types) == 0 {
		types = append(types, model.DefaultGzipTypes...)
	}
	gs.GzipTypes = types
}

// --- Routes ---

func NormalizeRoute(r *model.Route) {
	r.Name = strings.TrimSpace(r.Name)
	if r.PathPrefix == "" {
		r.PathPrefix = "/"
	}
	if !strings.HasPrefix(r.PathPrefix, "/") {
		r.PathPrefix = "/" + r.PathPrefix
	}
	switch r.LoadBalance {
	case "failover", "round_robin", "lowest_latency":
	default:
		r.LoadBalance = "failover"
	}
	if r.HealthIntervalSec <= 0 {
		r.HealthIntervalSec = 300
	}
	if r.ConnectTimeoutSec <= 0 {
		r.ConnectTimeoutSec = 6
	}
	if r.ResponseTimeoutSec <= 0 {
		r.ResponseTimeoutSec = 25
	}
	if r.RetryCount < 0 {
		r.RetryCount = 0
	}
	if r.RetryCount > 5 {
		r.RetryCount = 5
	}
	if r.RateLimitRPM > 0 && r.RateLimitBurst <= 0 {
		r.RateLimitBurst = 30
	}
	cleanDomains := make([]string, 0, len(r.Domains))
	for _, d := range r.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			cleanDomains = append(cleanDomains, d)
		}
	}
	r.Domains = cleanDomains
	if r.AllowedPaths == nil {
		r.AllowedPaths = []string{}
	}
	if r.BlockedPaths == nil {
		r.BlockedPaths = []string{}
	}
	if r.IPWhitelist == nil {
		r.IPWhitelist = []string{}
	}
	if r.IPBlacklist == nil {
		r.IPBlacklist = []string{}
	}
	if r.CacheRules == nil {
		r.CacheRules = []model.CacheRule{}
	}
	for i := range r.CacheRules {
		if r.CacheRules[i].MaxBodyKB <= 0 {
			r.CacheRules[i].MaxBodyKB = 512
		}
		if r.CacheRules[i].PathPrefix != "" && !strings.HasPrefix(r.CacheRules[i].PathPrefix, "/") {
			r.CacheRules[i].PathPrefix = "/" + r.CacheRules[i].PathPrefix
		}
	}
	if r.ReqHeadersSet == nil {
		r.ReqHeadersSet = map[string]string{}
	}
	if r.RespHeadersSet == nil {
		r.RespHeadersSet = map[string]string{}
	}
	if r.RespHeadersStrip == nil {
		r.RespHeadersStrip = []string{}
	}
	for i := range r.Upstreams {
		r.Upstreams[i].URL = strings.TrimRight(strings.TrimSpace(r.Upstreams[i].URL), "/")
		r.Upstreams[i].SNI = strings.TrimSpace(r.Upstreams[i].SNI)
		r.Upstreams[i].HostHeader = strings.TrimSpace(r.Upstreams[i].HostHeader)
		r.Upstreams[i].UpstreamProxy = strings.TrimSpace(r.Upstreams[i].UpstreamProxy)
		if r.Upstreams[i].Weight <= 0 {
			r.Upstreams[i].Weight = 1
		}
	}
}

func (s *Store) ListRoutes() ([]model.Route, error) {
	rows, err := s.db.Query(`SELECT id, name, enabled, config_json, created_at, updated_at FROM routes ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]model.Route, 0)
	for rows.Next() {
		var id int64
		var name, cfgJSON, cAt, uAt string
		var en int
		if err := rows.Scan(&id, &name, &en, &cfgJSON, &cAt, &uAt); err != nil {
			return nil, err
		}
		var r model.Route
		if err := json.Unmarshal([]byte(cfgJSON), &r); err != nil {
			continue
		}
		r.ID = id
		r.Name = name
		r.Enabled = en != 0
		r.CreatedAt = parseTime(cAt)
		r.UpdatedAt = parseTime(uAt)
		NormalizeRoute(&r)
		list = append(list, r)
	}
	return list, rows.Err()
}

func (s *Store) GetRoute(id int64) (*model.Route, error) {
	var name, cfgJSON, cAt, uAt string
	var en int
	err := s.db.QueryRow(
		`SELECT name, enabled, config_json, created_at, updated_at FROM routes WHERE id = ?`, id,
	).Scan(&name, &en, &cfgJSON, &cAt, &uAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var r model.Route
	if err := json.Unmarshal([]byte(cfgJSON), &r); err != nil {
		return nil, err
	}
	r.ID = id
	r.Name = name
	r.Enabled = en != 0
	r.CreatedAt = parseTime(cAt)
	r.UpdatedAt = parseTime(uAt)
	NormalizeRoute(&r)
	return &r, nil
}

func (s *Store) CreateRoute(r *model.Route) (*model.Route, error) {
	NormalizeRoute(r)
	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(
		`INSERT INTO routes (name, enabled, config_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		r.Name, boolToInt(r.Enabled), string(b), formatTime(now), formatTime(now),
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetRoute(id)
}

func (s *Store) UpdateRoute(id int64, r *model.Route) (*model.Route, error) {
	if _, err := s.GetRoute(id); err != nil {
		return nil, err
	}
	NormalizeRoute(r)
	r.ID = id
	now := time.Now().UTC()
	r.UpdatedAt = now
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(
		`UPDATE routes SET name = ?, enabled = ?, config_json = ?, updated_at = ? WHERE id = ?`,
		r.Name, boolToInt(r.Enabled), string(b), formatTime(now), id,
	)
	if err != nil {
		return nil, err
	}
	return s.GetRoute(id)
}

func (s *Store) ToggleRoute(id int64, enabled bool) (*model.Route, error) {
	r, err := s.GetRoute(id)
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled
	return s.UpdateRoute(id, r)
}

func (s *Store) DeleteRoute(id int64) error {
	res, err := s.db.Exec(`DELETE FROM routes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ReplaceAllRoutes(routes []model.Route) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM routes`); err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	for i := range routes {
		r := routes[i]
		NormalizeRoute(&r)
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT INTO routes (name, enabled, config_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
			r.Name, boolToInt(r.Enabled), string(b), now, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- TLS Certs ---

func (s *Store) ListCerts(includeKey bool) ([]model.TLSCert, error) {
	rows, err := s.db.Query(
		`SELECT id, name, domains_json, cert_pem, key_pem, not_after, issuer, enabled, created_at, updated_at
		 FROM tls_certs ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]model.TLSCert, 0)
	for rows.Next() {
		var c model.TLSCert
		var domainsJSON, notAfter, cAt, uAt string
		var en int
		if err := rows.Scan(&c.ID, &c.Name, &domainsJSON, &c.CertPEM, &c.KeyPEM, &notAfter, &c.Issuer, &en, &cAt, &uAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(domainsJSON), &c.Domains)
		c.HasKey = strings.TrimSpace(c.KeyPEM) != ""
		if !includeKey {
			c.KeyPEM = ""
		}
		c.NotAfter = parseTime(notAfter)
		c.Enabled = en != 0
		c.CreatedAt = parseTime(cAt)
		c.UpdatedAt = parseTime(uAt)
		list = append(list, c)
	}
	return list, rows.Err()
}

func (s *Store) GetCert(id int64) (*model.TLSCert, error) {
	var c model.TLSCert
	var domainsJSON, notAfter, cAt, uAt string
	var en int
	err := s.db.QueryRow(
		`SELECT id, name, domains_json, cert_pem, key_pem, not_after, issuer, enabled, created_at, updated_at
		 FROM tls_certs WHERE id = ?`, id,
	).Scan(&c.ID, &c.Name, &domainsJSON, &c.CertPEM, &c.KeyPEM, &notAfter, &c.Issuer, &en, &cAt, &uAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(domainsJSON), &c.Domains)
	c.HasKey = strings.TrimSpace(c.KeyPEM) != ""
	c.NotAfter = parseTime(notAfter)
	c.Enabled = en != 0
	c.CreatedAt = parseTime(cAt)
	c.UpdatedAt = parseTime(uAt)
	return &c, nil
}

func (s *Store) CreateCert(c *model.TLSCert) (*model.TLSCert, error) {
	now := formatTime(time.Now().UTC())
	dj, _ := json.Marshal(c.Domains)
	res, err := s.db.Exec(
		`INSERT INTO tls_certs (name, domains_json, cert_pem, key_pem, not_after, issuer, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(c.Name), string(dj), c.CertPEM, c.KeyPEM, formatTime(c.NotAfter), c.Issuer, boolToInt(c.Enabled), now, now,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetCert(id)
}

func (s *Store) UpdateCert(id int64, c *model.TLSCert) (*model.TLSCert, error) {
	existing, err := s.GetCert(id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(c.KeyPEM) == "" {
		c.KeyPEM = existing.KeyPEM
	}
	now := formatTime(time.Now().UTC())
	dj, _ := json.Marshal(c.Domains)
	_, err = s.db.Exec(
		`UPDATE tls_certs SET name = ?, domains_json = ?, cert_pem = ?, key_pem = ?, not_after = ?, issuer = ?, enabled = ?, updated_at = ?
		 WHERE id = ?`,
		strings.TrimSpace(c.Name), string(dj), c.CertPEM, c.KeyPEM, formatTime(c.NotAfter), c.Issuer, boolToInt(c.Enabled), now, id,
	)
	if err != nil {
		return nil, err
	}
	return s.GetCert(id)
}

func (s *Store) DeleteCert(id int64) error {
	res, err := s.db.Exec(`DELETE FROM tls_certs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Global Banned IPs ---

func (s *Store) ListBannedIPs() ([]model.BannedIP, error) {
	now := time.Now().UTC()
	rows, err := s.db.Query(`SELECT id, ip, reason, expires_at, created_at FROM banned_ips ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]model.BannedIP, 0)
	var expiredIDs []int64
	for rows.Next() {
		var b model.BannedIP
		var expStr, cAt string
		if err := rows.Scan(&b.ID, &b.IP, &b.Reason, &expStr, &cAt); err != nil {
			return nil, err
		}
		b.CreatedAt = parseTime(cAt)
		if strings.TrimSpace(expStr) != "" {
			t := parseTime(expStr)
			if !t.IsZero() && now.After(t) {
				expiredIDs = append(expiredIDs, b.ID)
				continue
			}
			b.ExpiresAt = &t
		}
		list = append(list, b)
	}
	_ = rows.Close()
	for _, eid := range expiredIDs {
		_, _ = s.db.Exec(`DELETE FROM banned_ips WHERE id = ?`, eid)
	}
	return list, nil
}

func (s *Store) BanIP(ip, reason string, ttlMinutes int) (*model.BannedIP, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, errors.New("IP 地址不能为空")
	}
	now := time.Now().UTC()
	expStr := ""
	var expPtr *time.Time
	if ttlMinutes > 0 {
		t := now.Add(time.Duration(ttlMinutes) * time.Minute)
		expStr = formatTime(t)
		expPtr = &t
	}
	_, err := s.db.Exec(
		`INSERT INTO banned_ips (ip, reason, expires_at, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at`,
		ip, strings.TrimSpace(reason), expStr, formatTime(now),
	)
	if err != nil {
		return nil, err
	}
	return &model.BannedIP{
		IP:        ip,
		Reason:    strings.TrimSpace(reason),
		ExpiresAt: expPtr,
		CreatedAt: now,
	}, nil
}

func (s *Store) UnbanIP(ip string) error {
	_, err := s.db.Exec(`DELETE FROM banned_ips WHERE ip = ?`, strings.TrimSpace(ip))
	return err
}
