package admin_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/admin"
	"github.com/xmg665/acc-pro-relay/internal/config"
	"github.com/xmg665/acc-pro-relay/internal/model"
	"github.com/xmg665/acc-pro-relay/internal/proxy"
	"github.com/xmg665/acc-pro-relay/internal/store"
	"github.com/xmg665/acc-pro-relay/web"
)

type testHarness struct {
	t        *testing.T
	cfg      config.Config
	store    *store.Store
	engine   *proxy.Engine
	srv      *admin.Server
	adminSrv *httptest.Server
	proxySrv *httptest.Server
	client   *http.Client
}

func newTestHarness(t *testing.T, adminPath string) *testHarness {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "relay-test.db")
	cfg := config.Config{
		AdminAddr:     ":0",
		HTTPAddr:      ":0",
		DBPath:        dbPath,
		AdminUser:     "admin",
		AdminPassword: "TestPassword@123",
		AdminPath:     adminPath,
	}
	st, err := store.Open(dbPath, cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	eng := proxy.NewEngine()
	routes, _ := st.ListRoutes()
	gs, _ := st.GetSettings()
	certs, _ := st.ListCerts(true)
	eng.Reload(routes, gs, certs)
	if bans, err := st.ListBannedIPs(); err == nil {
		eng.ReloadBans(bans)
	}

	staticFS, err := web.StaticFS()
	if err != nil {
		t.Fatalf("static fs: %v", err)
	}
	srv := admin.NewServer(cfg, st, eng, staticFS)
	adminTS := httptest.NewServer(srv.Handler())
	proxyTS := httptest.NewServer(eng.Handler(false))

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t.Cleanup(func() {
		proxyTS.Close()
		adminTS.Close()
		eng.Close()
		_ = st.Close()
	})

	return &testHarness{
		t:        t,
		cfg:      cfg,
		store:    st,
		engine:   eng,
		srv:      srv,
		adminSrv: adminTS,
		proxySrv: proxyTS,
		client:   client,
	}
}

func (h *testHarness) apiURL(path string) string {
	return h.adminSrv.URL + h.cfg.AdminPath + path
}

func (h *testHarness) doJSON(method, path string, body any) (*http.Response, []byte) {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.apiURL(path), r)
	if err != nil {
		h.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func (h *testHarness) login() {
	h.t.Helper()
	resp, body := h.doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username": h.cfg.AdminUser,
		"password": h.cfg.AdminPassword,
	})
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("login failed: %d %s", resp.StatusCode, string(body))
	}
}

func generateSelfSignedCert(t *testing.T, dnsNames []string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName:   dnsNames[0],
			Organization: []string{"acc-pro-relay-test"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestAuthAndAdminPathPrefix(t *testing.T) {
	h := newTestHarness(t, "/secret-panel")

	// Root without secret prefix -> 404
	resp, err := h.client.Get(h.adminSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on root with AdminPath, got %d", resp.StatusCode)
	}

	// Prefix lookalike -> 404
	resp, err = h.client.Get(h.adminSrv.URL + "/secret-panel-evil/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on prefix lookalike, got %d", resp.StatusCode)
	}

	// Exact prefix without trailing slash -> 302 redirect to /secret-panel/
	resp, err = h.client.Get(h.adminSrv.URL + "/secret-panel")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/secret-panel/" {
		t.Fatalf("expected 302 to /secret-panel/, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Health endpoint always accessible
	resp, err = h.client.Get(h.adminSrv.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", resp.StatusCode)
	}

	// Unauthenticated API -> 401
	resp, _ = h.doJSON(http.MethodGet, "/api/routes", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// Wrong password -> 401
	resp, _ = h.doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username": "admin",
		"password": "WrongPassword!",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong password, got %d", resp.StatusCode)
	}

	// Valid login -> 200
	h.login()
	resp, body := h.doJSON(http.MethodGet, "/api/auth/me", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"authenticated":true`) {
		t.Fatalf("expected authenticated me, got %d %s", resp.StatusCode, string(body))
	}

	// Change password -> relogin with new password
	resp, body = h.doJSON(http.MethodPut, "/api/auth/password", map[string]string{
		"old_password": "TestPassword@123",
		"new_password": "NewStrongPassword@99",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change password failed: %d %s", resp.StatusCode, string(body))
	}
	resp, _ = h.doJSON(http.MethodPost, "/api/auth/logout", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username": "admin",
		"password": "NewStrongPassword@99",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relogin with new password failed: %d", resp.StatusCode)
	}
}

func TestHotReloadFailoverAndPostRetry(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	var primaryHits atomic.Int64
	originPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		http.Error(w, "simulated 504 gateway timeout", http.StatusGatewayTimeout)
	}))
	defer originPrimary.Close()

	var backupHits atomic.Int64
	originBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		if r.Host != "wordpress.ai-jd.vip" {
			http.Error(w, "unexpected Host: "+r.Host, http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Real-IP") == "" {
			http.Error(w, "missing X-Real-IP", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Powered-By", "PHP/8.2")
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			_, _ = fmt.Fprintf(w, `{"origin":"backup","echo":%s}`, string(body))
			return
		}
		_, _ = w.Write([]byte(`{"origin":"backup","ok":true}`))
	}))
	defer originBackup.Close()

	originV2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"origin":"v2-live-reloaded"}`))
	}))
	defer originV2.Close()

	// Create route online -> immediately hot-reloaded
	routeReq := model.Route{
		Name:               "acc-pro-relay-test",
		Enabled:            true,
		Domains:            []string{"*"},
		PathPrefix:         "/",
		LoadBalance:        "failover",
		RetryCount:         2,
		RetryPostOnConnErr: true,
		ConnectTimeoutSec:  5,
		ResponseTimeoutSec: 10,
		RespHeadersStrip:   []string{"X-Powered-By"},
		RespHeadersSet:     map[string]string{"X-Edge-Node": "cn-sz-01"},
		Upstreams: []model.Upstream{
			{URL: originPrimary.URL, Weight: 10, HostHeader: "wordpress.ai-jd.vip", Enabled: true},
			{URL: originBackup.URL, Weight: 5, Backup: true, HostHeader: "wordpress.ai-jd.vip", Enabled: true},
		},
	}
	resp, body := h.doJSON(http.MethodPost, "/api/routes", routeReq)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route failed: %d %s", resp.StatusCode, string(body))
	}
	var created struct {
		Route model.Route `json:"route"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created route: %v", err)
	}
	routeID := created.Route.ID

	// 1) GET /9f3k2m/g0c hits primary (504) -> transparently fails over to backup (200)
	pResp, err := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("proxy GET failed: %v", err)
	}
	pBody, _ := io.ReadAll(pResp.Body)
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after 504 failover, got %d body=%s", pResp.StatusCode, string(pBody))
	}
	if !strings.Contains(string(pBody), `"origin":"backup"`) {
		t.Fatalf("expected backup origin response, got %s", string(pBody))
	}
	if pResp.Header.Get("X-Powered-By") != "" {
		t.Fatalf("expected X-Powered-By stripped, got %q", pResp.Header.Get("X-Powered-By"))
	}
	if pResp.Header.Get("X-Edge-Node") != "cn-sz-01" {
		t.Fatalf("expected custom response header X-Edge-Node=cn-sz-01, got %q", pResp.Header.Get("X-Edge-Node"))
	}
	if primaryHits.Load() < 1 || backupHits.Load() < 1 {
		t.Fatalf("expected both primary (%d) and backup (%d) hit", primaryHits.Load(), backupHits.Load())
	}

	// 2) POST /9f3k2m/q1x with JSON body -> buffers body and retries on 504 -> succeeds on backup!
	loginJSON := `{"email":"user@test.com","password":"123"}`
	postResp, err := http.Post(h.proxySrv.URL+"/9f3k2m/q1x", "application/json", strings.NewReader(loginJSON))
	if err != nil {
		t.Fatalf("proxy POST failed: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !strings.Contains(string(postBody), `"email":"user@test.com"`) {
		t.Fatalf("expected POST 504 failover with intact body, got %d %s", postResp.StatusCode, string(postBody))
	}

	// 3) Live edit route -> switch upstream to originV2 without restart
	routeReq.Upstreams = []model.Upstream{
		{URL: originV2.URL, Weight: 10, Enabled: true},
	}
	resp, body = h.doJSON(http.MethodPut, fmt.Sprintf("/api/routes/%d", routeID), routeReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update route failed: %d %s", resp.StatusCode, string(body))
	}
	v2Resp, err := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("proxy GET after live edit failed: %v", err)
	}
	v2Body, _ := io.ReadAll(v2Resp.Body)
	v2Resp.Body.Close()
	if v2Resp.StatusCode != http.StatusOK || !strings.Contains(string(v2Body), "v2-live-reloaded") {
		t.Fatalf("expected instant hot reload to originV2, got %d %s", v2Resp.StatusCode, string(v2Body))
	}

	// 4) Toggle route disabled -> immediately stops matching; toggle enabled -> works again
	resp, _ = h.doJSON(http.MethodPatch, fmt.Sprintf("/api/routes/%d/toggle", routeID), map[string]bool{"enabled": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("toggle off failed: %d", resp.StatusCode)
	}
	offResp, _ := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	offResp.Body.Close()
	if offResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when route disabled, got %d", offResp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPatch, fmt.Sprintf("/api/routes/%d/toggle", routeID), map[string]bool{"enabled": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("toggle on failed: %d", resp.StatusCode)
	}
	onResp, _ := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	onResp.Body.Close()
	if onResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after re-enabling route, got %d", onResp.StatusCode)
	}
}

func TestMicroCacheSingleflightAndAuthBypass(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := originHits.Add(1)
		if r.URL.Path == "/9f3k2m/setcookie" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "secret"})
			_, _ = fmt.Fprintf(w, `{"hit":%d}`, n)
			return
		}
		time.Sleep(100 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache") // test IgnoreOriginNoCache
		_, _ = fmt.Fprintf(w, `{"config_version":1,"hit":%d}`, n)
	}))
	defer origin.Close()

	routeReq := model.Route{
		Name:       "cache-route",
		Enabled:    true,
		Domains:    []string{"*"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
		CacheRules: []model.CacheRule{
			{PathPrefix: "/9f3k2m/g0c", Exact: true, TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 256},
			{PathPrefix: "/9f3k2m/setcookie", Exact: true, TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 256},
		},
	}
	resp, body := h.doJSON(http.MethodPost, "/api/routes", routeReq)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create cache route failed: %d %s", resp.StatusCode, string(body))
	}

	// 15 concurrent requests to /9f3k2m/g0c -> singleflight collapses them to 1 origin call!
	var wg sync.WaitGroup
	errCh := make(chan error, 15)
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
			if err != nil {
				errCh <- err
				return
			}
			_, _ = io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("unexpected status %d", r.StatusCode)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := originHits.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 15 requests into 1 origin hit, got %d", got)
	}

	// Next request must be a pure memory HIT
	hitResp, err := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatal(err)
	}
	hitResp.Body.Close()
	if hitResp.Header.Get("X-Relay-Cache") != "HIT" {
		t.Fatalf("expected X-Relay-Cache=HIT, got %q", hitResp.Header.Get("X-Relay-Cache"))
	}
	if originHits.Load() != 1 {
		t.Fatalf("cache HIT should not hit origin, hits=%d", originHits.Load())
	}

	// Request with Authorization header MUST bypass cache
	authReq, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+"/9f3k2m/g0c", nil)
	authReq.Header.Set("Authorization", "Bearer user-token-abc")
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatal(err)
	}
	authResp.Body.Close()
	if authResp.Header.Get("X-Relay-Cache") != "BYPASS" {
		t.Fatalf("expected Authorization request to BYPASS cache, got %q", authResp.Header.Get("X-Relay-Cache"))
	}
	if originHits.Load() != 2 {
		t.Fatalf("expected Authorization request to reach origin (hits=2), got %d", originHits.Load())
	}

	// Request with Cookie MUST bypass cache
	cookieReq, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+"/9f3k2m/g0c", nil)
	cookieReq.Header.Set("Cookie", "wp_logged_in=1")
	cookieResp, err := http.DefaultClient.Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	cookieResp.Body.Close()
	if cookieResp.Header.Get("X-Relay-Cache") != "BYPASS" || originHits.Load() != 3 {
		t.Fatalf("expected Cookie request to BYPASS cache (hits=3), got cache=%q hits=%d", cookieResp.Header.Get("X-Relay-Cache"), originHits.Load())
	}

	// Origin response containing Set-Cookie MUST NOT be cached
	sc1, _ := http.Get(h.proxySrv.URL + "/9f3k2m/setcookie")
	sc1.Body.Close()
	sc2, _ := http.Get(h.proxySrv.URL + "/9f3k2m/setcookie")
	sc2.Body.Close()
	if sc2.Header.Get("X-Relay-Cache") == "HIT" {
		t.Fatalf("response with Set-Cookie must never be cached!")
	}

	// Purge cache -> next /9f3k2m/g0c becomes MISS
	resp, _ = h.doJSON(http.MethodPost, "/api/cache/purge", map[string]int64{"route_id": 0})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("purge cache failed: %d", resp.StatusCode)
	}
	afterPurge, _ := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	afterPurge.Body.Close()
	if afterPurge.Header.Get("X-Relay-Cache") != "MISS" {
		t.Fatalf("expected MISS after cache purge, got %q", afterPurge.Header.Get("X-Relay-Cache"))
	}
}

func TestSecurityLogsOnlineIPsAndGlobalBan(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer origin.Close()

	routeReq := model.Route{
		Name:           "guarded-route",
		Enabled:        true,
		Domains:        []string{"*"},
		PathPrefix:     "/",
		RealIPHeader:   "X-Test-Client-IP",
		AllowedPaths:   []string{"/9f3k2m/"},
		BlockedPaths:   []string{"/9f3k2m/secret"},
		RateLimitRPM:   60,
		RateLimitBurst: 3,
		Upstreams:      []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	}
	resp, body := h.doJSON(http.MethodPost, "/api/routes", routeReq)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route failed: %d %s", resp.StatusCode, string(body))
	}

	sendAs := func(ip, path, ua string) int {
		req, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+path, nil)
		req.Header.Set("X-Test-Client-IP", ip)
		req.Header.Set("User-Agent", ua)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request %s failed: %v", path, err)
		}
		_, _ = io.ReadAll(r.Body)
		r.Body.Close()
		return r.StatusCode
	}

	// Path not in AllowedPaths -> default stealth 404 without hitting origin
	if code := sendAs("203.0.113.10", "/wp-login.php", "ScannerBot/1.0"); code != http.StatusNotFound {
		t.Fatalf("expected 404 for disallowed path, got %d", code)
	}
	// Path in BlockedPaths -> default stealth 404 without hitting origin
	if code := sendAs("203.0.113.10", "/9f3k2m/secret", "ScannerBot/1.0"); code != http.StatusNotFound {
		t.Fatalf("expected 404 for blocked path under default stealth setting, got %d", code)
	}
	// Hot-reload DefaultBlockStatus=403 via Settings API -> blocked path immediately returns 403
	gs := model.DefaultGlobalSettings()
	gs.DefaultBlockStatus = 403
	resp, _ = h.doJSON(http.MethodPut, "/api/settings", gs)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update settings failed: %d", resp.StatusCode)
	}
	if code := sendAs("203.0.113.10", "/9f3k2m/secret", "ScannerBot/1.0"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked path after hot-reloading DefaultBlockStatus=403, got %d", code)
	}
	if originHits.Load() != 0 {
		t.Fatalf("blocked paths should never hit origin, got %d hits", originHits.Load())
	}

	// Rate limit burst = 3 on 203.0.113.20
	okCount, limitedCount := 0, 0
	for i := 0; i < 6; i++ {
		code := sendAs("203.0.113.20", "/9f3k2m/g0c", "AccPro-Client/1.2.1")
		if code == http.StatusOK {
			okCount++
		} else if code == http.StatusTooManyRequests {
			limitedCount++
		}
	}
	if okCount != 3 || limitedCount != 3 {
		t.Fatalf("expected 3 ok and 3 rate-limited (429), got ok=%d limited=%d", okCount, limitedCount)
	}

	// Query real-time access logs by IP
	resp, body = h.doJSON(http.MethodGet, "/api/logs?q=203.0.113.20&limit=50", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logs query failed: %d %s", resp.StatusCode, string(body))
	}
	var logResp struct {
		Items []model.AccessLogEntry `json:"items"`
	}
	if err := json.Unmarshal(body, &logResp); err != nil {
		t.Fatal(err)
	}
	if len(logResp.Items) < 6 {
		t.Fatalf("expected >=6 log entries for 203.0.113.20, got %d", len(logResp.Items))
	}
	if logResp.Items[0].UserAgent != "AccPro-Client/1.2.1" {
		t.Fatalf("expected User-Agent recorded in log, got %q", logResp.Items[0].UserAgent)
	}

	// Export CSV
	csvResp, err := h.client.Get(h.apiURL("/api/logs/export?q=203.0.113.20"))
	if err != nil {
		t.Fatal(err)
	}
	csvBytes, _ := io.ReadAll(csvResp.Body)
	csvResp.Body.Close()
	if csvResp.StatusCode != http.StatusOK || !strings.Contains(csvResp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(csvBytes), "203.0.113.20") {
		t.Fatalf("CSV export invalid: status=%d ct=%q body=%s", csvResp.StatusCode, csvResp.Header.Get("Content-Type"), string(csvBytes))
	}

	// Online IPs query
	resp, body = h.doJSON(http.MethodGet, "/api/online-ips?window=5&sort=requests", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("online-ips failed: %d %s", resp.StatusCode, string(body))
	}
	var onlineResp struct {
		Items       []model.OnlineIPStat `json:"items"`
		OnlineCount int                  `json:"online_count"`
	}
	if err := json.Unmarshal(body, &onlineResp); err != nil {
		t.Fatal(err)
	}
	if onlineResp.OnlineCount < 2 {
		t.Fatalf("expected at least 2 online IPs, got %d", onlineResp.OnlineCount)
	}

	// Dashboard snapshot checks (OnlineIPCount + TopPaths)
	resp, body = h.doJSON(http.MethodGet, "/api/dashboard", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard failed: %d %s", resp.StatusCode, string(body))
	}
	var dashResp struct {
		Metrics model.MetricsSnapshot `json:"metrics"`
	}
	if err := json.Unmarshal(body, &dashResp); err != nil {
		t.Fatal(err)
	}
	if dashResp.Metrics.OnlineIPCount < 2 || len(dashResp.Metrics.TopPaths) == 0 {
		t.Fatalf("expected online_ip_count>=2 and non-empty top_paths, got online=%d top=%d", dashResp.Metrics.OnlineIPCount, len(dashResp.Metrics.TopPaths))
	}

	// One-click global IP ban -> immediate 403 -> unban -> immediate 200
	if code := sendAs("203.0.113.55", "/9f3k2m/g0c", "NormalUser"); code != http.StatusOK {
		t.Fatalf("expected 200 before ban, got %d", code)
	}
	resp, body = h.doJSON(http.MethodPost, "/api/bans", map[string]any{
		"ip":          "203.0.113.55",
		"reason":      "高频扫描测试封禁",
		"ttl_minutes": 60,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ban IP failed: %d %s", resp.StatusCode, string(body))
	}
	beforeBanHits := originHits.Load()
	if code := sendAs("203.0.113.55", "/9f3k2m/g0c", "NormalUser"); code != http.StatusForbidden {
		t.Fatalf("expected immediate 403 after global IP ban, got %d", code)
	}
	if originHits.Load() != beforeBanHits {
		t.Fatalf("banned IP request should never touch origin")
	}

	// Online IP list should reflect banned=true for 203.0.113.55
	resp, body = h.doJSON(http.MethodGet, "/api/online-ips?q=203.0.113.55", nil)
	if !strings.Contains(string(body), `"banned":true`) {
		t.Fatalf("expected banned=true in online-ips for banned IP, got %s", string(body))
	}

	// Unban -> immediately 200 again
	resp, body = h.doJSON(http.MethodDelete, "/api/bans?ip=203.0.113.55", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unban IP failed: %d %s", resp.StatusCode, string(body))
	}
	if code := sendAs("203.0.113.55", "/9f3k2m/g0c", "NormalUser"); code != http.StatusOK {
		t.Fatalf("expected immediate 200 after unban, got %d", code)
	}
}

func TestDynamicSNITLSHotReloadAndDedicatedPort(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-tls-and-port"))
	}))
	defer origin.Close()

	// Start dynamic-SNI HTTPS listener backed by engine TLSManager
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsSrv := &http.Server{
		Handler: h.engine.Handler(true),
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: h.engine.TLSManager().GetCertificate,
		},
	}
	go func() {
		_ = httpsSrv.ServeTLS(httpsLn, "", "")
	}()
	defer httpsSrv.Close()

	// Upload self-signed cert for exact + wildcard domain -> hot-loaded immediately
	certPEM, keyPEM := generateSelfSignedCert(t, []string{"relay-test.local", "*.sub.local"})
	resp, body := h.doJSON(http.MethodPost, "/api/certs", map[string]any{
		"name":     "test-wildcard",
		"cert_pem": certPEM,
		"key_pem":  keyPEM,
		"enabled":  true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create cert failed: %d %s", resp.StatusCode, string(body))
	}

	// Find a free port for dedicated route listener
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dedicatedPort := tmpLn.Addr().(*net.TCPAddr).Port
	tmpLn.Close()

	// Create route for HTTPS domains + a second route for dedicated port
	resp, body = h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "https-domains",
		Enabled:    true,
		Domains:    []string{"relay-test.local", "*.sub.local"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create https route failed: %d %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "dedicated-port-route",
		Enabled:    true,
		Domains:    []string{"*"},
		ListenPort: dedicatedPort,
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create dedicated port route failed: %d %s", resp.StatusCode, string(body))
	}
	var dedCreated struct {
		Route model.Route `json:"route"`
	}
	_ = json.Unmarshal(body, &dedCreated)

	// Verify HTTPS exact SNI + wildcard SNI
	for _, sni := range []string{"relay-test.local", "api.sub.local"} {
		tlsClient := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ServerName:         sni,
					InsecureSkipVerify: true,
				},
			},
		}
		req, _ := http.NewRequest(http.MethodGet, "https://"+httpsLn.Addr().String()+"/ping", nil)
		req.Host = sni
		r, err := tlsClient.Do(req)
		if err != nil {
			t.Fatalf("HTTPS request for SNI %s failed: %v", sni, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || string(b) != "hello-tls-and-port" {
			t.Fatalf("SNI %s unexpected response: %d %s", sni, r.StatusCode, string(b))
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "relay-test.local" {
			t.Fatalf("SNI %s did not serve hot-reloaded cert", sni)
		}
	}

	// Verify dedicated port listener is live
	dedResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", dedicatedPort))
	if err != nil {
		t.Fatalf("dedicated port %d request failed: %v", dedicatedPort, err)
	}
	dedBody, _ := io.ReadAll(dedResp.Body)
	dedResp.Body.Close()
	if dedResp.StatusCode != http.StatusOK || string(dedBody) != "hello-tls-and-port" {
		t.Fatalf("dedicated port unexpected response: %d %s", dedResp.StatusCode, string(dedBody))
	}

	// Delete dedicated port route -> listener should close cleanly
	resp, _ = h.doJSON(http.MethodDelete, fmt.Sprintf("/api/routes/%d", dedCreated.Route.ID), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete dedicated route failed: %d", resp.StatusCode)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", dedicatedPort)); err == nil {
		t.Fatalf("expected dedicated port %d to be closed after deleting route", dedicatedPort)
	}
}

func TestExportImportRoundtrip(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	// Create 1 route & customize settings
	resp, body := h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "backup-me",
		Enabled:    true,
		Domains:    []string{"cn.example.com"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: "https://158.178.232.1", Weight: 10, SNI: "wordpress.ai-jd.vip", HostHeader: "wordpress.ai-jd.vip", Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route failed: %d %s", resp.StatusCode, string(body))
	}
	gs := model.DefaultGlobalSettings()
	gs.SiteTitle = "中国广州中转节点 #1"
	resp, _ = h.doJSON(http.MethodPut, "/api/settings", gs)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save settings failed: %d", resp.StatusCode)
	}

	// Export bundle
	resp, exported := h.doJSON(http.MethodGet, "/api/export", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export failed: %d %s", resp.StatusCode, string(exported))
	}
	var bundle model.ExportBundle
	if err := json.Unmarshal(exported, &bundle); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	if len(bundle.Routes) != 1 || bundle.Settings.SiteTitle != "中国广州中转节点 #1" {
		t.Fatalf("unexpected export contents: routes=%d title=%q", len(bundle.Routes), bundle.Settings.SiteTitle)
	}

	// Import into a brand new clean harness
	h2 := newTestHarness(t, "")
	h2.login()
	resp, body = h2.doJSON(http.MethodPost, "/api/import", bundle)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %s", resp.StatusCode, string(body))
	}
	resp, body = h2.doJSON(http.MethodGet, "/api/routes", nil)
	if !strings.Contains(string(body), `"backup-me"`) {
		t.Fatalf("expected imported route in new instance, got %s", string(body))
	}
	resp, body = h2.doJSON(http.MethodGet, "/api/settings", nil)
	if !strings.Contains(string(body), "中国广州中转节点 #1") {
		t.Fatalf("expected imported settings in new instance, got %s", string(body))
	}
}

func TestCacheEncodingOversizeAndDomainPriority(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	largeBody := strings.Repeat("A", 4096)
	originCatchAll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("from-catch-all"))
	}))
	defer originCatchAll.Close()

	originSpecific := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(largeBody))
			return
		}
		// Verify proxy forces identity encoding on cacheable fetch
		if strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("CORRUPTED_BROTLI_BYTES"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"origin":"wildcard-seox9","clean":true}`))
	}))
	defer originSpecific.Close()

	// Create catch-all route FIRST, then specific wildcard *.seox9.com SECOND
	resp, body := h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "catch-all-first",
		Enabled:    true,
		Domains:    []string{"*"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: originCatchAll.URL, Weight: 10, Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create catch-all failed: %d %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "seox9-wildcard-second",
		Enabled:    true,
		Domains:    []string{"*.seox9.com"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: originSpecific.URL, Weight: 10, Enabled: true}},
		CacheRules: []model.CacheRule{
			{PathPrefix: "/9f3k2m/g0c", Exact: true, TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 64},
			{PathPrefix: "/large", Exact: true, TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 1},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create wildcard route failed: %d %s", resp.StatusCode, string(body))
	}

	// 1) Wildcard *.seox9.com must beat earlier catch-all *, AND Accept-Encoding: br must NOT poison cache
	req1, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+"/9f3k2m/g0c", nil)
	req1.Host = "api9.seox9.com"
	req1.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK || !strings.Contains(string(b1), `"origin":"wildcard-seox9"`) {
		t.Fatalf("expected wildcard-seox9 clean response, got %d %s", r1.StatusCode, string(b1))
	}

	// Second client with plain Accept-Encoding gets cached clean JSON
	req2, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+"/9f3k2m/g0c", nil)
	req2.Host = "api9.seox9.com"
	r2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.Header.Get("X-Relay-Cache") != "HIT" || !strings.Contains(string(b2), `"clean":true`) {
		t.Fatalf("expected clean cached HIT, got cache=%q body=%s", r2.Header.Get("X-Relay-Cache"), string(b2))
	}

	// 2) Oversized response (4KB > 1KB max_body_kb) must stream completely without truncation
	reqLarge, _ := http.NewRequest(http.MethodGet, h.proxySrv.URL+"/large", nil)
	reqLarge.Host = "api9.seox9.com"
	rL, err := http.DefaultClient.Do(reqLarge)
	if err != nil {
		t.Fatal(err)
	}
	bL, _ := io.ReadAll(rL.Body)
	rL.Body.Close()
	if rL.StatusCode != http.StatusOK || len(bL) != len(largeBody) {
		t.Fatalf("oversize response must not be truncated: expected len=%d got status=%d len=%d", len(largeBody), rL.StatusCode, len(bL))
	}
}

func TestSystemOpsSwitchUploadUpdateAndUninstall(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer origin.Close()

	// Create active route
	resp, body := h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "switch-test",
		Enabled:    true,
		Domains:    []string{"*"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route failed: %d %s", resp.StatusCode, string(body))
	}

	// 1) System info endpoint
	resp, body = h.doJSON(http.MethodGet, "/api/system/info", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"goos":"`+runtime.GOOS+`"`) {
		t.Fatalf("system info failed: %d %s", resp.StatusCode, string(body))
	}

	// 2) Master proxy pause switch -> 503 immediately -> resume -> 200 immediately
	rBefore, _ := http.Get(h.proxySrv.URL + "/ping")
	rBefore.Body.Close()
	if rBefore.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before pause, got %d", rBefore.StatusCode)
	}

	resp, body = h.doJSON(http.MethodPost, "/api/system/proxy-switch", map[string]bool{"paused": true})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"proxy_paused":true`) {
		t.Fatalf("pause switch failed: %d %s", resp.StatusCode, string(body))
	}

	// Saving unrelated global settings must preserve proxy_paused=true
	gs := model.DefaultGlobalSettings()
	gs.SiteTitle = "维护模式测试"
	resp, _ = h.doJSON(http.MethodPut, "/api/settings", gs)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save settings failed: %d", resp.StatusCode)
	}

	rPaused, _ := http.Get(h.proxySrv.URL + "/ping")
	rPaused.Body.Close()
	if rPaused.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when proxy paused, got %d", rPaused.StatusCode)
	}

	resp, _ = h.doJSON(http.MethodPost, "/api/system/proxy-switch", map[string]bool{"paused": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resume switch failed: %d", resp.StatusCode)
	}
	rResumed, _ := http.Get(h.proxySrv.URL + "/ping")
	rResumed.Body.Close()
	if rResumed.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after resume, got %d", rResumed.StatusCode)
	}

	// 3) Offline binary upload self-update (for China servers without GitHub access)
	fakeBinDir := t.TempDir()
	fakeExecPath := filepath.Join(fakeBinDir, "acc-pro-relay")
	if runtime.GOOS == "windows" {
		fakeExecPath += ".exe"
	}
	oldContent := []byte("OLD-BINARY-CONTENT-v1")
	if err := os.WriteFile(fakeExecPath, oldContent, 0755); err != nil {
		t.Fatal(err)
	}
	var restarted atomic.Bool
	h.srv.SetSysOpsHooks(&admin.SysOpsHooks{
		ExecPathFn: func() (string, error) { return fakeExecPath, nil },
		VerifyBinaryFn: func(tmpPath string) (string, error) {
			return "acc-pro-relay v2.0.0-uploaded", nil
		},
		RestartFn: func(execPath string) {
			restarted.Store(true)
		},
		MinUploadBytes: 16,
	})

	uploadFile := func(filename string, payload []byte) (*http.Response, []byte) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(payload)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, h.apiURL("/api/system/upload-update"), &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		res, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}

	// 3a) Invalid magic header MUST be rejected (400) and NOT overwrite executable
	badResp, badBody := uploadFile("not-a-binary.txt", []byte("hello world not an executable binary"))
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid binary magic, got %d %s", badResp.StatusCode, string(badBody))
	}
	if !strings.Contains(string(badBody), `"steps"`) || !strings.Contains(string(badBody), `"status":"error"`) {
		t.Fatalf("failed upload should return execution steps with error entry: %s", string(badBody))
	}

	// 3b) Valid platform magic header succeeds, swaps executable atomically, creates .bak, and invokes restart
	var magic []byte
	switch runtime.GOOS {
	case "linux":
		magic = []byte{0x7f, 'E', 'L', 'F'}
	case "windows":
		magic = []byte{'M', 'Z', 0x90, 0x00}
	default:
		magic = []byte{0xcf, 0xfa, 0xed, 0xfe}
	}
	newPayload := append(magic, []byte("-NEW-ACC-PRO-RELAY-BINARY-v2.0.0-DATA")...)
	expectedSum := sha256.Sum256(newPayload)

	okResp, okBody := uploadFile("acc-pro-relay-new", newPayload)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid binary upload, got %d %s", okResp.StatusCode, string(okBody))
	}
	if !strings.Contains(string(okBody), hex.EncodeToString(expectedSum[:])) || !strings.Contains(string(okBody), "v2.0.0-uploaded") {
		t.Fatalf("unexpected upload response: %s", string(okBody))
	}
	var okData struct {
		Steps []struct {
			Status string `json:"status"`
			Msg    string `json:"msg"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(okBody, &okData); err != nil || len(okData.Steps) < 5 {
		t.Fatalf("expected execution steps in upload response: err=%v body=%s", err, string(okBody))
	}
	for _, st := range okData.Steps {
		if st.Status == "error" {
			t.Fatalf("successful upload should not contain error steps: %s", string(okBody))
		}
	}
	if !restarted.Load() {
		t.Fatalf("expected restart hook to be triggered after upload update")
	}
	gotNew, err := os.ReadFile(fakeExecPath)
	if err != nil || !bytes.Equal(gotNew, newPayload) {
		t.Fatalf("executable was not atomically replaced: err=%v len=%d", err, len(gotNew))
	}
	gotBak, err := os.ReadFile(fakeExecPath + ".bak")
	if err != nil || !bytes.Equal(gotBak, oldContent) {
		t.Fatalf("backup .bak does not match previous binary: err=%v got=%q", err, string(gotBak))
	}

	// 4) Uninstall guard rejects missing/wrong confirmation string
	resp, _ = h.doJSON(http.MethodPost, "/api/system/uninstall", map[string]any{"confirm": "yes", "purge_data": false})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong uninstall confirm, got %d", resp.StatusCode)
	}
}

func TestHealthDefaultsAndManualRouteProbeUpdatesState(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	var newConns atomic.Int64
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"pad":"` + strings.Repeat("a", 6000) + `"}`))
	}))
	origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	origin.Start()
	defer origin.Close()

	// 1) Creating a route without health_interval_sec defaults to 300s (not 30s)
	resp, body := h.doJSON(http.MethodPost, "/api/routes", model.Route{
		Name:       "probe-default-test",
		Enabled:    true,
		Domains:    []string{"*"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route failed: %d %s", resp.StatusCode, string(body))
	}
	var created struct {
		Route model.Route `json:"route"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal route: %v", err)
	}
	if created.Route.HealthIntervalSec != 300 {
		t.Fatalf("expected default health_interval_sec=300, got %d", created.Route.HealthIntervalSec)
	}

	// 2) Send 1 real proxied request, then trigger manual POST /api/routes/{id}/probe:
	//    it must reuse the live TCP connection AND immediately persist health state in GET /api/routes!
	pResp, err := http.Get(h.proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("proxy GET failed: %v", err)
	}
	_, _ = io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()

	resp, body = h.doJSON(http.MethodPost, fmt.Sprintf("/api/routes/%d/probe", created.Route.ID), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manual route probe failed: %d %s", resp.StatusCode, string(body))
	}
	if newConns.Load() != 1 {
		t.Fatalf("expected manual route probe to reuse existing keep-alive connection, got %d connections", newConns.Load())
	}

	resp, body = h.doJSON(http.MethodGet, "/api/routes", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list routes failed: %d %s", resp.StatusCode, string(body))
	}
	var listResp struct {
		Health []model.UpstreamHealth `json:"health"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal list routes: %v", err)
	}
	if len(listResp.Health) != 1 || !listResp.Health[0].Healthy || listResp.Health[0].StatusCode != http.StatusOK || listResp.Health[0].CheckedAt.IsZero() {
		t.Fatalf("expected manual probe to update recorded health state, got %+v", listResp.Health)
	}
}




func TestSettingsGzipDefaultsAndPartialSavePreserved(t *testing.T) {
	h := newTestHarness(t, "")
	h.login()

	resp, body := h.doJSON(http.MethodGet, "/api/settings", nil)
	var gs model.GlobalSettings
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &gs) != nil {
		t.Fatalf("get settings failed: %d %s", resp.StatusCode, body)
	}
	if !gs.GzipEnabled || gs.GzipMinLength != 1024 || gs.GzipCompLevel != 5 || len(gs.GzipTypes) != len(model.DefaultGzipTypes) {
		t.Fatalf("unexpected gzip defaults: %+v", gs)
	}

	// Custom gzip settings, level out of range gets normalized.
	resp, _ = h.doJSON(http.MethodPut, "/api/settings", map[string]any{
		"gzip_enabled": true, "gzip_min_length": 2048, "gzip_comp_level": 42,
		"gzip_types": []string{" Application/JSON ", "text/yaml", "text/yaml"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save failed: %d", resp.StatusCode)
	}
	// An older panel that does not know gzip_* fields must not wipe them.
	resp, _ = h.doJSON(http.MethodPut, "/api/settings", map[string]any{"site_title": "x", "log_ring_size": 500})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("partial save failed: %d", resp.StatusCode)
	}
	_, body = h.doJSON(http.MethodGet, "/api/settings", nil)
	gs = model.GlobalSettings{}
	_ = json.Unmarshal(body, &gs)
	if !gs.GzipEnabled || gs.GzipMinLength != 2048 || gs.GzipCompLevel != 5 ||
		strings.Join(gs.GzipTypes, ",") != "application/json,text/yaml" || gs.SiteTitle != "x" {
		t.Fatalf("gzip settings not preserved/normalized: %+v", gs)
	}
}
