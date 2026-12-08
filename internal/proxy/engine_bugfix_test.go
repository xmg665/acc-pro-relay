package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

func cachedRoute(upstreamURL string) model.Route {
	return model.Route{
		ID:         1,
		Name:       "cache-test",
		Enabled:    true,
		Domains:    []string{"*"},
		PathPrefix: "/",
		Upstreams:  []model.Upstream{{URL: upstreamURL, Weight: 10, Enabled: true}},
		CacheRules: []model.CacheRule{{PathPrefix: "/cfg", Exact: true, TTLSeconds: 60, MaxBodyKB: 256}},
	}
}

// A HEAD request on a cached path must not store an empty body that later GETs receive.
func TestCacheHeadDoesNotPoisonGet(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("config-body"))
	}))
	defer origin.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{cachedRoute(origin.URL)}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	headResp, err := http.Head(px.URL + "/cfg")
	if err != nil {
		t.Fatalf("HEAD failed: %v", err)
	}
	_ = headResp.Body.Close()

	resp, err := http.Get(px.URL + "/cfg")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "config-body" {
		t.Fatalf("GET after HEAD returned %q, want %q (cache poisoned by HEAD)", body, "config-body")
	}
	if got := resp.Header.Get("X-Relay-Cache"); got != "HIT" {
		t.Fatalf("expected cache HIT after HEAD warmed it, got %q", got)
	}
}

// Concurrent waiters must not receive another client's non-cacheable response (e.g. Set-Cookie).
func TestSingleflightDoesNotShareUncacheableResponse(t *testing.T) {
	var hits atomic.Int64
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			<-release // hold the first fetch so the others pile up behind singleflight
		}
		w.Header().Set("Set-Cookie", "sid=user-"+string(rune('0'+n)))
		_, _ = w.Write([]byte("private"))
	}))
	defer origin.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{cachedRoute(origin.URL)}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	const n = 5
	cookies := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := http.Get(px.URL + "/cfg")
			if err != nil {
				t.Errorf("GET %d failed: %v", i, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			cookies[i] = resp.Header.Get("Set-Cookie")
		}(i)
	}
	time.Sleep(300 * time.Millisecond)
	close(release)
	wg.Wait()

	seen := map[string]int{}
	for _, c := range cookies {
		seen[c]++
	}
	for c, cnt := range seen {
		if cnt > 1 {
			t.Fatalf("Set-Cookie %q was delivered to %d different clients", c, cnt)
		}
	}
}

// The shared origin fetch must survive the first client disconnecting.
func TestSingleflightSurvivesLeaderDisconnect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write([]byte("shared"))
	}))
	defer origin.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{cachedRoute(origin.URL)}, model.DefaultGlobalSettings(), nil)
	px := httptest.NewServer(eng.Handler(false))
	defer px.Close()

	// Leader: gives up after 100ms.
	go func() {
		c := &http.Client{Timeout: 100 * time.Millisecond}
		if resp, err := c.Get(px.URL + "/cfg"); err == nil {
			_ = resp.Body.Close()
		}
	}()
	time.Sleep(30 * time.Millisecond)

	resp, err := http.Get(px.URL + "/cfg")
	if err != nil {
		t.Fatalf("follower GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "shared" {
		t.Fatalf("follower got %d %q after leader disconnected, want 200 \"shared\"", resp.StatusCode, body)
	}
}

// A chunked POST that fails on the first upstream must not be retried with an empty body.
func TestChunkedPostNotRetriedWithEmptyBody(t *testing.T) {
	var backupBodies []string
	var mu sync.Mutex
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		backupBodies = append(backupBodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer backup.Close()

	// Primary that refuses connections.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	eng := NewEngine()
	defer eng.Close()
	eng.Reload([]model.Route{{
		ID:                 2,
		Name:               "post-test",
		Enabled:            true,
		Domains:            []string{"*"},
		PathPrefix:         "/",
		LoadBalance:        "failover",
		RetryCount:         1,
		RetryPostOnConnErr: true,
		Upstreams: []model.Upstream{
			{URL: deadURL, Weight: 10, Enabled: true},
			{URL: backup.URL, Weight: 5, Backup: true, Enabled: true},
		},
	}}, model.DefaultGlobalSettings(), nil)

	// Large chunked body (> retry buffer) so it is streamed, not buffered.
	payload := bytes.Repeat([]byte("x"), maxRetryableBodyBytes+1024)
	req := httptest.NewRequest(http.MethodPost, "/upload", io.NopCloser(bytes.NewReader(payload)))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	eng.Handler(false).ServeHTTP(rec, req)

	mu.Lock()
	defer mu.Unlock()
	for _, b := range backupBodies {
		if len(b) != len(payload) {
			t.Fatalf("backup received a body of %d bytes, want %d (or no retry at all)", len(b), len(payload))
		}
	}
}
