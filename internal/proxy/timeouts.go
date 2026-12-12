package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

// 超时优化 (timeout tuning) for client API traffic.
//
// Client apps (subscription refresh, panel API calls) usually give up after ~10-15s.
// With the default 25s upstream response-header timeout, a hung primary upstream used to
// consume the whole client budget before failover even started. Now, while a further
// upstream remains to be tried, each attempt waits at most failoverHeaderTimeout for
// response headers; the last attempt keeps the full route response timeout.

const (
	minFailoverHeaderTimeout = 5 * time.Second
	maxFailoverHeaderTimeout = 10 * time.Second
	maxProbeTimeout          = 20 * time.Second
	probeResponseTimeoutCap  = 10 * time.Second
)

var errFailoverHeaderTimeout = fmt.Errorf("upstream response header timeout, failing over: %w", context.DeadlineExceeded)

func routeConnectTimeout(r model.Route) time.Duration {
	if r.ConnectTimeoutSec > 0 {
		return time.Duration(r.ConnectTimeoutSec) * time.Second
	}
	return 6 * time.Second
}

func routeResponseTimeout(r model.Route) time.Duration {
	if r.ResponseTimeoutSec > 0 {
		return time.Duration(r.ResponseTimeoutSec) * time.Second
	}
	return 25 * time.Second
}

// failoverHeaderTimeout = response timeout / 2, clamped to [5s, 10s] and never above the
// route's own response timeout.
func failoverHeaderTimeout(r model.Route) time.Duration {
	respTO := routeResponseTimeout(r)
	d := respTO / 2
	if d < minFailoverHeaderTimeout {
		d = minFailoverHeaderTimeout
	}
	if d > maxFailoverHeaderTimeout {
		d = maxFailoverHeaderTimeout
	}
	if d > respTO {
		d = respTO
	}
	return d
}

// probeTimeout follows the route's connect timeout (cross-border TLS can need it) plus a
// bounded wait for the health endpoint, instead of a fixed 6s total that produced false
// "red" results on slow links.
func probeTimeout(r model.Route) time.Duration {
	respTO := routeResponseTimeout(r)
	if respTO > probeResponseTimeoutCap {
		respTO = probeResponseTimeoutCap
	}
	d := routeConnectTimeout(r) + respTO
	if d > maxProbeTimeout {
		d = maxProbeTimeout
	}
	return d
}

// headerTimeoutGuard cancels an upstream attempt that has not produced response headers
// within the deadline. Once headers arrive the timer is disarmed and the attempt context
// lives until the response body is closed, so streaming bodies are never cut off.
type headerTimeoutGuard struct {
	cancel   context.CancelFunc
	timer    *time.Timer
	timedOut atomic.Bool
}

func newHeaderTimeoutGuard(parent context.Context, d time.Duration) (context.Context, *headerTimeoutGuard) {
	ctx, cancel := context.WithCancel(parent)
	g := &headerTimeoutGuard{cancel: cancel}
	g.timer = time.AfterFunc(d, func() {
		g.timedOut.Store(true)
		cancel()
	})
	return ctx, g
}

// abort releases the guard when the request was never sent. Safe on nil.
func (g *headerTimeoutGuard) abort() {
	if g == nil {
		return
	}
	g.timer.Stop()
	g.cancel()
}

// finish disarms the timer after RoundTrip returns. Safe on nil.
func (g *headerTimeoutGuard) finish(resp *http.Response, err error) (*http.Response, error) {
	if g == nil {
		return resp, err
	}
	stopped := g.timer.Stop()
	if err == nil && !stopped && g.timedOut.Load() {
		// Timer fired right after headers arrived: the context is already cancelled and the
		// body is unusable, so treat it as a timeout as well.
		_ = resp.Body.Close()
		resp, err = nil, errFailoverHeaderTimeout
	}
	if err != nil {
		if g.timedOut.Load() {
			err = errFailoverHeaderTimeout
		}
		g.cancel()
		return nil, err
	}
	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: g.cancel}
	return resp, nil
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}
