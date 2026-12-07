package proxy

import (
	"net"
	"strings"
	"sync"
	"time"
)

type IPMatcher struct {
	ips  map[string]struct{}
	nets []*net.IPNet
}

func NewIPMatcher(entries []string) *IPMatcher {
	m := &IPMatcher{
		ips: make(map[string]struct{}),
	}
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				m.nets = append(m.nets, ipNet)
			}
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			m.ips[ip.String()] = struct{}{}
		}
	}
	return m
}

func (m *IPMatcher) Empty() bool {
	return m == nil || (len(m.ips) == 0 && len(m.nets) == 0)
}

func (m *IPMatcher) Contains(ipStr string) bool {
	if m == nil || m.Empty() {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if _, ok := m.ips[ip.String()]; ok {
		return true
	}
	for _, n := range m.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	lastGC  time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string]*bucket),
		lastGC:  time.Now(),
	}
}

// Allow checks whether `key` (e.g. "routeID|clientIP") is allowed under rpm & burst.
func (rl *RateLimiter) Allow(key string, rpm int, burst int) bool {
	if rpm <= 0 {
		return true
	}
	if burst <= 0 {
		burst = 30
	}
	ratePerSec := float64(rpm) / 60.0
	now := time.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastGC) > 2*time.Minute && len(rl.buckets) > 2000 {
		for k, b := range rl.buckets {
			if now.Sub(b.lastSeen) > 5*time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.lastGC = now
	}

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &bucket{
			tokens:   float64(burst) - 1,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now
	b.tokens += elapsed * ratePerSec
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}
