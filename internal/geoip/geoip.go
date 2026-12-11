// Package geoip resolves client IPs to a human readable location
// (country / province / city / ISP) fully offline, using the ip2region
// xdb database. No IP ever leaves the process.
//
// The IPv4 database is embedded (gzip) in the binary, so it works out of
// the box. Optional overrides / IPv6 support:
//
//   - RELAY_IP2REGION_V4 or <data dir>/ip2region_v4.xdb  — newer IPv4 db
//   - RELAY_IP2REGION_V6 or <data dir>/ip2region_v6.xdb  — enables IPv6
//
// Lookups are cached in memory, so repeated queries for the same IP on the
// online-IP / access-log pages cost a single map read.
package geoip

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

//go:embed db/ip2region_v4.xdb.gz
var embeddedV4 []byte

const maxCacheEntries = 50000

type resolver struct {
	mu sync.Mutex // xdb.Searcher mutates internal counters on Search, so serialize calls
	v4 *xdb.Searcher
	v6 *xdb.Searcher

	cacheMu sync.RWMutex
	cache   map[string]string
}

var (
	dataDir  string
	initOnce sync.Once
	res      *resolver
)

// Configure sets the directory searched for optional xdb files (usually the
// directory holding the SQLite database). Call before the first Lookup.
func Configure(dir string) {
	dataDir = dir
}

func pickFile(envKey, name string) string {
	if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
		return p
	}
	if dataDir == "" {
		return ""
	}
	p := filepath.Join(dataDir, name)
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

func loadSearcher(version *xdb.Version, path string) (*xdb.Searcher, error) {
	buf, err := xdb.LoadContentFromFile(path)
	if err != nil {
		return nil, err
	}
	return xdb.NewWithBuffer(version, buf)
}

func initResolver() {
	r := &resolver{cache: make(map[string]string, 1024)}

	if p := pickFile("RELAY_IP2REGION_V4", "ip2region_v4.xdb"); p != "" {
		if s, err := loadSearcher(xdb.IPv4, p); err == nil {
			r.v4 = s
			log.Printf("geoip: loaded IPv4 database from %s", p)
		} else {
			log.Printf("geoip: failed to load %s (%v), falling back to embedded db", p, err)
		}
	}
	if r.v4 == nil {
		if zr, err := gzip.NewReader(bytes.NewReader(embeddedV4)); err == nil {
			if buf, err := io.ReadAll(zr); err == nil {
				if s, err := xdb.NewWithBuffer(xdb.IPv4, buf); err == nil {
					r.v4 = s
				} else {
					log.Printf("geoip: embedded IPv4 db invalid: %v", err)
				}
			}
		}
	}
	if p := pickFile("RELAY_IP2REGION_V6", "ip2region_v6.xdb"); p != "" {
		if s, err := loadSearcher(xdb.IPv6, p); err == nil {
			r.v6 = s
			log.Printf("geoip: loaded IPv6 database from %s", p)
		} else {
			log.Printf("geoip: failed to load %s: %v", p, err)
		}
	}
	res = r
}

// Lookup returns a short location label such as "中国 广东省 东莞市 移动",
// "内网" for private / reserved addresses, or "" when unknown.
func Lookup(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	initOnce.Do(initResolver)
	r := res

	r.cacheMu.RLock()
	v, ok := r.cache[ip]
	r.cacheMu.RUnlock()
	if ok {
		return v
	}

	v = r.resolve(ip)

	r.cacheMu.Lock()
	if len(r.cache) >= maxCacheEntries {
		r.cache = make(map[string]string, 1024)
	}
	r.cache[ip] = v
	r.cacheMu.Unlock()
	return v
}

// LookupCIDR resolves the network address of a CIDR (or a plain IP).
func LookupCIDR(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return ""
		}
		return Lookup(n.IP.String())
	}
	return Lookup(s)
}

func (r *resolver) resolve(ipStr string) string {
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return ""
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified() {
		return "内网"
	}
	var s *xdb.Searcher
	if v4 := parsed.To4(); v4 != nil {
		parsed = v4
		s = r.v4
	} else {
		s = r.v6
	}
	if s == nil {
		return ""
	}
	r.mu.Lock()
	region, err := s.Search(parsed.String())
	r.mu.Unlock()
	if err != nil {
		return ""
	}
	return Format(region)
}

// Format turns an ip2region record ("国家|省份|城市|ISP|ISO") into a compact
// label, dropping empty / "0" fields and repeated names.
func Format(region string) string {
	parts := strings.Split(region, "|")
	if len(parts) > 4 {
		parts = parts[:4] // trailing field is the ISO country code
	}
	if len(parts) > 0 && strings.EqualFold(parts[0], "Reserved") {
		return "内网"
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "0" {
			continue
		}
		dup := false
		for _, o := range out {
			if o == p {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}
