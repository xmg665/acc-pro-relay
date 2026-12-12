package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

func getWithAE(t *testing.T, url, ae string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if ae != "" {
		req.Header.Set("Accept-Encoding", ae)
	}
	// Explicit Accept-Encoding disables Go's transparent decompression, so we see raw bytes.
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, b
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

func TestClientAPIGzipCachedAndDynamic(t *testing.T) {
	bigJSON := `{"data":"` + strings.Repeat("acc-pro-relay ", 300) + `"}`
	bigYAML := "proxies:\n" + strings.Repeat("  - name: node\n    server: example.com\n", 100)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/big":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, bigJSON)
		case "/api/small":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/sub.yaml":
			w.Header().Set("Content-Type", "text/yaml")
			_, _ = io.WriteString(w, bigYAML)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, strings.Repeat("<p>x</p>", 500))
		case "/pre-gz":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes([]byte(bigJSON), 1))
		}
	}))
	defer origin.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{{
		ID: 1, Name: "api", Enabled: true, Domains: []string{"*"}, PathPrefix: "/",
		Upstreams: []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
		CacheRules: []model.CacheRule{
			{PathPrefix: "/api/", TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 256},
		},
	}}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	// Cached API: MISS then HIT, both gzipped for gzip clients.
	for _, want := range []string{"MISS", "HIT"} {
		resp, body := getWithAE(t, px.URL+"/api/big", "gzip, deflate, br")
		if resp.Header.Get("X-Relay-Cache") != want {
			t.Fatalf("expected cache %s, got %s", want, resp.Header.Get("X-Relay-Cache"))
		}
		if resp.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
			t.Fatalf("expected gzip + Vary, got CE=%q Vary=%q", resp.Header.Get("Content-Encoding"), resp.Header.Get("Vary"))
		}
		if resp.Header.Get("ETag") != `W/"v1"` {
			t.Fatalf("expected weak ETag, got %q", resp.Header.Get("ETag"))
		}
		if string(gunzip(t, body)) != bigJSON || len(body) >= len(bigJSON) {
			t.Fatalf("bad gzip body (len %d)", len(body))
		}
	}
	// Same cache entry, client without gzip: plain body, still Vary.
	resp, body := getWithAE(t, px.URL+"/api/big", "identity")
	if resp.Header.Get("Content-Encoding") != "" || string(body) != bigJSON || resp.Header.Get("Vary") == "" {
		t.Fatalf("identity client should get plain body with Vary, CE=%q", resp.Header.Get("Content-Encoding"))
	}
	// gzip;q=0 must be honoured.
	resp, _ = getWithAE(t, px.URL+"/api/big", "gzip;q=0, br")
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip;q=0 must not get gzip")
	}
	// Below gzip_min_length (1k): untouched.
	resp, body = getWithAE(t, px.URL+"/api/small", "gzip")
	if resp.Header.Get("Content-Encoding") != "" || string(body) != `{"ok":true}` {
		t.Fatalf("small body must not be gzipped")
	}

	// Dynamic (non-cached) yaml subscription: streamed gzip.
	resp, body = getWithAE(t, px.URL+"/sub.yaml", "gzip")
	if resp.Header.Get("Content-Encoding") != "gzip" || string(gunzip(t, body)) != bigYAML {
		t.Fatalf("dynamic yaml should be gzipped, CE=%q", resp.Header.Get("Content-Encoding"))
	}
	// Type not in gzip_types: untouched.
	resp, _ = getWithAE(t, px.URL+"/page", "gzip")
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("text/html is not in gzip_types and must not be compressed")
	}
	// Origin already gzipped: passthrough, no double compression.
	resp, body = getWithAE(t, px.URL+"/pre-gz", "gzip")
	if resp.Header.Get("Content-Encoding") != "gzip" || string(gunzip(t, body)) != bigJSON {
		t.Fatalf("pre-gzipped origin body must pass through once-compressed")
	}

	// gzip disabled in settings: nothing compressed.
	gs := model.DefaultGlobalSettings()
	gs.GzipEnabled = false
	eng.Reload([]model.Route{{
		ID: 1, Name: "api", Enabled: true, Domains: []string{"*"}, PathPrefix: "/",
		Upstreams: []model.Upstream{{URL: origin.URL, Weight: 10, Enabled: true}},
	}}, gs, nil)
	resp, _ = getWithAE(t, px.URL+"/sub.yaml", "gzip")
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip disabled but response compressed")
	}
}

func TestCDNStaleFailsOverAndHitIsNotHealthProof(t *testing.T) {
	var primaryHits, backupHits atomic.Int64
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("CF-Cache-Status", "STALE") // CDN masking a dead origin
		_, _ = io.WriteString(w, `{"from":"stale-cdn"}`)
	}))
	defer primary.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"from":"backup"}`)
	}))
	defer backup.Close()

	eng := NewEngine()
	defer eng.Close()
	route := model.Route{
		ID: 7, Name: "cdn", Enabled: true, Domains: []string{"*"}, PathPrefix: "/", LoadBalance: "failover", RetryCount: 1,
		Upstreams: []model.Upstream{
			{URL: primary.URL, Weight: 10, Enabled: true},
			{URL: backup.URL, Weight: 5, Backup: true, Enabled: true},
		},
	}
	eng.Reload([]model.Route{route}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	for i := 0; i < circuitThreshold; i++ {
		_, b := getWithAE(t, px.URL+"/api/client", "")
		if !strings.Contains(string(b), "backup") {
			t.Fatalf("CDN STALE from primary must fail over to backup, got %s", b)
		}
	}
	before := primaryHits.Load()
	_, _ = getWithAE(t, px.URL+"/api/client", "")
	if primaryHits.Load() != before {
		t.Fatalf("after %d STALE responses the primary circuit should be open", circuitThreshold)
	}

	// Single upstream: stale content is still delivered (better than an error).
	eng.Reload([]model.Route{{
		ID: 9, Name: "single", Enabled: true, Domains: []string{"*"}, PathPrefix: "/",
		Upstreams: []model.Upstream{{URL: primary.URL, Weight: 10, Enabled: true}},
	}}, model.DefaultGlobalSettings(), nil)
	_, b := getWithAE(t, px.URL+"/api/client", "")
	if !strings.Contains(string(b), "stale-cdn") {
		t.Fatalf("single upstream should still deliver stale content, got %s", b)
	}
	_ = backupHits.Load()

	// Probes: cache-busting query + no-cache header; HIT is unverified, STALE is failure.
	var gotQuery, gotCC atomic.Value
	var mode atomic.Value
	mode.Store("HIT")
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery.Store(r.URL.RawQuery)
		gotCC.Store(r.Header.Get("Cache-Control"))
		w.Header().Set("X-Cache", mode.Load().(string)+" from cloudfront")
		_, _ = io.WriteString(w, "ok")
	}))
	defer probeSrv.Close()
	pr := model.Route{ID: 8, HealthCheckPath: "/9f3k2m/g0c?token=1"}
	res := eng.ProbeSingle(context.Background(), pr, model.Upstream{URL: probeSrv.URL})
	if q := gotQuery.Load().(string); !strings.Contains(q, "token=1&_acc_probe=") {
		t.Fatalf("probe must add cache buster, query=%q", q)
	}
	if gotCC.Load().(string) != "no-cache" {
		t.Fatalf("probe must send Cache-Control: no-cache")
	}
	if res.CDNCache != "HIT" || !res.Healthy {
		t.Fatalf("expected HIT result, got %+v", res)
	}
	mode.Store("Stale")
	res = eng.ProbeSingle(context.Background(), pr, model.Upstream{URL: probeSrv.URL})
	if res.Healthy || res.CDNCache != "STALE" {
		t.Fatalf("STALE probe must be unhealthy, got %+v", res)
	}

	// applyProbeResult: HIT does not heal an unhealthy upstream.
	key := "99|x"
	eng.ensureHealthState(99, "x", key)
	eng.markUpstreamFailure(key, 0, "down")
	eng.applyProbeResult(key, model.UpstreamHealth{Healthy: true, StatusCode: 200, CDNCache: "HIT"})
	st := eng.ensureHealthState(99, "x", key)
	st.mu.RLock()
	healthy := st.healthy
	st.mu.RUnlock()
	if healthy {
		t.Fatalf("CDN HIT probe must not mark a failed upstream healthy")
	}
}

func TestFastFailoverOnHungPrimaryAndNoStoreErrors(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer hung.Close()
	defer close(release)
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, "backup-ok")
	}))
	defer backup.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{{
		ID: 3, Name: "ff", Enabled: true, Domains: []string{"*"}, PathPrefix: "/", LoadBalance: "failover",
		RetryCount: 1, ResponseTimeoutSec: 10, // failover header timeout = 5s
		Upstreams: []model.Upstream{
			{URL: hung.URL, Weight: 10, Enabled: true},
			{URL: backup.URL, Weight: 5, Backup: true, Enabled: true},
		},
	}}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	t0 := time.Now()
	_, body := getWithAE(t, px.URL+"/api/x", "")
	el := time.Since(t0)
	if string(body) != "backup-ok" {
		t.Fatalf("expected failover to backup, got %q", body)
	}
	if el < 4*time.Second || el > 8*time.Second {
		t.Fatalf("expected failover after ~5s, took %v", el)
	}

	// Slow-but-alive body after headers must not be cut by the failover guard.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		time.Sleep(6 * time.Second)
		_, _ = io.WriteString(w, "tail")
	}))
	defer slow.Close()
	eng.Reload([]model.Route{{
		ID: 4, Name: "slow", Enabled: true, Domains: []string{"*"}, PathPrefix: "/", LoadBalance: "failover",
		RetryCount: 1, ResponseTimeoutSec: 10,
		Upstreams: []model.Upstream{
			{URL: slow.URL, Weight: 10, Enabled: true},
			{URL: backup.URL, Weight: 5, Backup: true, Enabled: true},
		},
	}}, model.DefaultGlobalSettings(), nil)
	_, body = getWithAE(t, px.URL+"/stream", "")
	if string(body) != "tail" {
		t.Fatalf("streamed body cut off: %q", body)
	}

	// Relay-generated 502 carries no-store so a front CDN can't cache it.
	eng.Reload([]model.Route{{
		ID: 5, Name: "dead", Enabled: true, Domains: []string{"*"}, PathPrefix: "/",
		Upstreams: []model.Upstream{{URL: "http://127.0.0.1:1", Weight: 10, Enabled: true}},
	}}, model.DefaultGlobalSettings(), nil)
	resp, _ := getWithAE(t, px.URL+"/api/x", "")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("expected 502 with no-store, got %d %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}

func TestTimeoutHelpers(t *testing.T) {
	cases := []struct {
		resp int
		want time.Duration
	}{{0, 10 * time.Second}, {25, 10 * time.Second}, {12, 6 * time.Second}, {6, 5 * time.Second}, {3, 3 * time.Second}}
	for _, c := range cases {
		if got := failoverHeaderTimeout(model.Route{ResponseTimeoutSec: c.resp}); got != c.want {
			t.Fatalf("failoverHeaderTimeout(%d)=%v want %v", c.resp, got, c.want)
		}
	}
	if got := probeTimeout(model.Route{}); got != 16*time.Second {
		t.Fatalf("default probe timeout %v", got)
	}
	if got := probeTimeout(model.Route{ConnectTimeoutSec: 15, ResponseTimeoutSec: 30}); got != maxProbeTimeout {
		t.Fatalf("probe timeout cap %v", got)
	}
}
