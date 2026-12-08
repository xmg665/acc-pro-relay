package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

func TestHealthProbeSkipsWhenIdleOrTrafficVerified(t *testing.T) {
	var primaryProbeHits atomic.Int64
	var primaryTrafficHits atomic.Int64
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			primaryProbeHits.Add(1)
		} else {
			primaryTrafficHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"from":"primary"}`))
	}))
	defer primarySrv.Close()

	var backupProbeHits atomic.Int64
	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			backupProbeHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"from":"backup"}`))
	}))
	defer backupSrv.Close()

	eng := NewEngine()
	defer eng.Close()

	route := model.Route{
		ID:                1,
		Name:              "acc-pro-seox9",
		Enabled:           true,
		Domains:           []string{"*"},
		PathPrefix:        "/",
		LoadBalance:       "failover",
		HealthCheckPath:   "/9f3k2m/g0c",
		HealthIntervalSec: 30,
		RetryCount:        1,
		Upstreams: []model.Upstream{
			{URL: primarySrv.URL, Weight: 10, Backup: false, Enabled: true},
			{URL: backupSrv.URL, Weight: 5, Backup: true, Enabled: true},
		},
		CacheRules: []model.CacheRule{
			{PathPrefix: "/9f3k2m/g0c", Exact: true, TTLSeconds: 60, IgnoreOriginNoCache: true, MaxBodyKB: 256},
		},
	}
	eng.Reload([]model.Route{route}, model.DefaultGlobalSettings(), nil)

	// 1) Completely idle route (no client traffic): must NOT send background probes even across multiple intervals.
	base := time.Now().UTC()
	eng.runHealthCheckTick(base)
	eng.runHealthCheckTick(base.Add(35 * time.Second))
	eng.runHealthCheckTick(base.Add(90 * time.Second))
	if primaryProbeHits.Load() != 0 || backupProbeHits.Load() != 0 {
		t.Fatalf("expected 0 probes on idle healthy route, got primary=%d backup=%d", primaryProbeHits.Load(), backupProbeHits.Load())
	}

	// 2) Real client request hits /9f3k2m/g0c (populates 60s cache) -> real traffic verified primary.
	proxySrv := httptest.NewServer(eng.Handler(false))
	defer proxySrv.Close()

	resp, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("client GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if primaryTrafficHits.Load() != 1 {
		t.Fatalf("expected 1 real origin hit, got %d", primaryTrafficHits.Load())
	}

	// Subsequent client cache hits keep route active, while effectiveInterval respects 60s cache TTL (+5s = 65s).
	// Neither primary nor backup should be actively probed during the cache window!
	tNow := time.Now().UTC()
	for _, offset := range []time.Duration{10 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second} {
		hitResp, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
		if err != nil {
			t.Fatalf("cached GET failed: %v", err)
		}
		_ = hitResp.Body.Close()
		eng.runHealthCheckTick(tNow.Add(offset))
	}
	if primaryProbeHits.Load() != 0 || backupProbeHits.Load() != 0 {
		t.Fatalf("expected 0 probes while real traffic & cache window active, got primary=%d backup=%d", primaryProbeHits.Load(), backupProbeHits.Load())
	}
}

func TestHealthProbeReusesUpstreamConnectionsAndDrainsLargeBody(t *testing.T) {
	// Return an 8 KB response body (> old 4096-byte drain limit) to verify keep-alive connection reuse!
	largePayload := `{"data":"` + strings.Repeat("x", 8192) + `"}`
	var newConns atomic.Int64
	var probeHits atomic.Int64

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			probeHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(largePayload))
	}))
	origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	origin.Start()
	defer origin.Close()

	eng := NewEngine()
	defer eng.Close()

	route := model.Route{
		ID:                2,
		Name:              "reuse-conn-route",
		Enabled:           true,
		Domains:           []string{"*"},
		PathPrefix:        "/",
		LoadBalance:       "failover",
		HealthCheckPath:   "/9f3k2m/g0c",
		HealthIntervalSec: 30,
		Upstreams: []model.Upstream{
			{URL: origin.URL, Weight: 10, Enabled: true},
		},
	}
	eng.Reload([]model.Route{route}, model.DefaultGlobalSettings(), nil)

	proxySrv := httptest.NewServer(eng.Handler(false))
	defer proxySrv.Close()

	// 1) Real proxied traffic establishes 1 persistent keep-alive connection on up.transport.
	resp, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}
	_ = resp.Body.Close()

	// 2) Run 3 sequential probes via ProbeRouteUpstream (uses the same compiled up.transport).
	for i := 0; i < 3; i++ {
		res := eng.ProbeRouteUpstream(context.Background(), route, route.Upstreams[0])
		if !res.Healthy || res.StatusCode != http.StatusOK {
			t.Fatalf("probe #%d failed: %+v", i, res)
		}
	}

	// 3) Another real proxied request should STILL reuse the exact same keep-alive connection.
	resp2, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("second proxied GET failed: %v", err)
	}
	_ = resp2.Body.Close()

	if probeHits.Load() != 3 {
		t.Fatalf("expected 3 probe requests, got %d", probeHits.Load())
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected real traffic and probes to reuse 1 TCP connection (even with 8KB body), got %d new connections", got)
	}
}

func TestHealthProbeRecoveryAfterPrimaryFailureAndPauseSkip(t *testing.T) {
	var primaryDown atomic.Bool
	primaryDown.Store(true)
	var primaryProbeHits atomic.Int64

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			primaryProbeHits.Add(1)
		}
		if primaryDown.Load() {
			http.Error(w, "upstream down", http.StatusGatewayTimeout)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"from":"primary"}`))
	}))
	defer primarySrv.Close()

	var backupProbeHits atomic.Int64
	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			backupProbeHits.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true,"from":"backup"}`))
	}))
	defer backupSrv.Close()

	eng := NewEngine()
	defer eng.Close()

	route := model.Route{
		ID:                3,
		Name:              "failover-recovery",
		Enabled:           true,
		Domains:           []string{"*"},
		PathPrefix:        "/",
		LoadBalance:       "failover",
		HealthCheckPath:   "/9f3k2m/g0c",
		HealthIntervalSec: 30,
		RetryCount:        1,
		Upstreams: []model.Upstream{
			{URL: primarySrv.URL, Weight: 10, Backup: false, Enabled: true},
			{URL: backupSrv.URL, Weight: 5, Backup: true, Enabled: true},
		},
	}
	gs := model.DefaultGlobalSettings()
	eng.Reload([]model.Route{route}, gs, nil)

	proxySrv := httptest.NewServer(eng.Handler(false))
	defer proxySrv.Close()

	// Real request fails on primary (504) -> transparently succeeds on backup -> primary marked unhealthy.
	resp, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("proxy GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 failover response, got %d", resp.StatusCode)
	}

	// Pause proxy globally -> even unhealthy primary MUST NOT be probed while paused!
	pausedSettings := gs
	pausedSettings.ProxyPaused = true
	eng.Reload([]model.Route{route}, pausedSettings, nil)
	eng.runHealthCheckTick(time.Now().UTC().Add(40 * time.Second))
	if primaryProbeHits.Load() != 0 {
		t.Fatalf("expected 0 probes when ProxyPaused=true, got %d", primaryProbeHits.Load())
	}

	// Resume proxy -> tick at +10s is before 30s interval (0 probes); tick at +35s probes primary and recovers it!
	eng.Reload([]model.Route{route}, gs, nil)
	now := time.Now().UTC()
	eng.runHealthCheckTick(now.Add(10 * time.Second))
	if primaryProbeHits.Load() != 0 {
		t.Fatalf("expected 0 recovery probes before 30s interval, got %d", primaryProbeHits.Load())
	}

	primaryDown.Store(false)
	eng.runHealthCheckTick(now.Add(35 * time.Second))
	if primaryProbeHits.Load() != 1 {
		t.Fatalf("expected 1 recovery probe to primary after 35s, got %d", primaryProbeHits.Load())
	}
	if backupProbeHits.Load() != 0 {
		t.Fatalf("expected 0 probes to healthy backup with recent traffic, got %d", backupProbeHits.Load())
	}

	// Primary should now be healthy again!
	key := "3|" + primarySrv.URL
	eng.healthMu.RLock()
	st := eng.health[key]
	eng.healthMu.RUnlock()
	if st == nil {
		t.Fatalf("missing health state for primary")
	}
	st.mu.RLock()
	recovered := st.healthy && st.failStreak == 0
	st.mu.RUnlock()
	if !recovered {
		t.Fatalf("expected primary to be marked healthy after recovery probe")
	}

	// Once recovered and idle, subsequent ticks must NOT send any more probes.
	eng.runHealthCheckTick(now.Add(80 * time.Second))
	if primaryProbeHits.Load() != 1 {
		t.Fatalf("expected no further probes after recovery when idle, got %d", primaryProbeHits.Load())
	}
}

func TestHealthProbeLowestLatencySecondaryPrimary(t *testing.T) {
	var fastProbes, slowProbes atomic.Int64
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			fastProbes.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":"fast"}`))
	}))
	defer fastSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "acc-pro-relay-probe/") {
			slowProbes.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":"slow"}`))
	}))
	defer slowSrv.Close()

	eng := NewEngine()
	defer eng.Close()

	route := model.Route{
		ID:                4,
		Name:              "lowest-latency-route",
		Enabled:           true,
		Domains:           []string{"*"},
		PathPrefix:        "/",
		LoadBalance:       "lowest_latency",
		HealthCheckPath:   "/9f3k2m/g0c",
		HealthIntervalSec: 30,
		Upstreams: []model.Upstream{
			{URL: fastSrv.URL, Weight: 10, Enabled: true},
			{URL: slowSrv.URL, Weight: 10, Enabled: true},
		},
	}
	eng.Reload([]model.Route{route}, model.DefaultGlobalSettings(), nil)

	// Seed latency so fastSrv is preferred by lowest_latency.
	eng.markUpstreamSuccess("4|"+fastSrv.URL, 200, 10, false)
	eng.markUpstreamSuccess("4|"+slowSrv.URL, 200, 200, false)

	proxySrv := httptest.NewServer(eng.Handler(false))
	defer proxySrv.Close()

	// Real traffic goes to fastSrv.
	resp, err := http.Get(proxySrv.URL + "/9f3k2m/g0c")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	_ = resp.Body.Close()

	// Immediately tick: route is active, fastSrv has fresh real traffic (skipped),
	// slowSrv has NO real traffic yet so it SHOULD be probed to refresh latency!
	eng.runHealthCheckTick(time.Now().UTC())
	if fastProbes.Load() != 0 {
		t.Fatalf("expected 0 probes on traffic-verified fast primary, got %d", fastProbes.Load())
	}
	if slowProbes.Load() != 1 {
		t.Fatalf("expected 1 probe on quiet secondary primary in lowest_latency mode, got %d", slowProbes.Load())
	}
}
