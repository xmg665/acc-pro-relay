package proxy

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 防 CDN 假绿 (CDN false-green guard)
//
// When an upstream sits behind a CDN (Cloudflare, CloudFront, Fastly, nginx proxy_cache,
// 宝塔/阿里云/腾讯云 CDN …), a "200 OK" may be answered from the CDN cache while the real
// origin is down. Counting such a response as proof of upstream health keeps the upstream
// "green", suppresses failover to a backup, and lets the smart probe scheduler skip probes.
//
//   - STALE / UPDATING / served-stale responses mean the CDN could not reach the origin:
//     treated as an upstream failure (the response is still delivered to the client).
//   - HIT responses never touched the origin: they neither prove nor disprove health,
//     so they are not recorded as success.
//   - Health probes add a cache-busting query + no-cache headers so they reach the origin.

type cdnCacheState int

const (
	cdnNone  cdnCacheState = iota // no CDN cache indication (MISS/BYPASS/DYNAMIC/absent)
	cdnHit                        // answered from CDN cache without contacting origin
	cdnStale                      // CDN served stale content (origin unreachable / erroring)
)

func (s cdnCacheState) String() string {
	switch s {
	case cdnHit:
		return "HIT"
	case cdnStale:
		return "STALE"
	default:
		return ""
	}
}

var cdnCacheHeaders = []string{
	"CF-Cache-Status", // Cloudflare
	"X-Cache-Status",  // nginx $upstream_cache_status (宝塔常用)
	"X-Proxy-Cache",   // nginx custom
	"X-Cache",         // CloudFront / Fastly / Varnish / 国内 CDN
	"X-Cache-Lookup",  // 腾讯云 CDN
	"Cdn-Cache",       // BunnyCDN
	"X-Relay-Cache",   // a chained acc-pro-relay hop
}

// detectCDNCache inspects upstream response headers for CDN cache indicators.
func detectCDNCache(h http.Header) cdnCacheState {
	state := cdnNone
	for _, name := range cdnCacheHeaders {
		for _, raw := range h.Values(name) {
			v := strings.ToUpper(raw)
			switch {
			case strings.Contains(v, "STALE"), strings.Contains(v, "UPDATING"),
				strings.Contains(v, "REVALIDATED_STALE"), strings.Contains(v, "EXPIRED_STALE"):
				return cdnStale
			case strings.Contains(v, "MISS"), strings.Contains(v, "BYPASS"),
				strings.Contains(v, "DYNAMIC"), strings.Contains(v, "EXPIRED"),
				strings.Contains(v, "REVALIDATED"), strings.Contains(v, "PASS"):
				// origin was contacted on this request
			case strings.Contains(v, "HIT"):
				state = cdnHit
			}
		}
	}
	// RFC 9111 Warning 110/111 = response is stale / revalidation failed.
	for _, wv := range h.Values("Warning") {
		if strings.HasPrefix(strings.TrimSpace(wv), "110") || strings.HasPrefix(strings.TrimSpace(wv), "111") {
			return cdnStale
		}
	}
	return state
}

// withProbeCacheBuster appends a unique query parameter so CDNs keyed on the full URL
// cannot answer health probes from cache.
func withProbeCacheBuster(target string, now time.Time) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "_acc_probe=" + strconv.FormatInt(now.UnixNano(), 36)
}

// setNoStore marks relay-generated error responses as non-cacheable so a CDN in front
// of the relay cannot keep serving (or masking) them.
func setNoStore(h http.Header) {
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate")
	h.Set("Pragma", "no-cache")
}
