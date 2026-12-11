package geoip

import (
	"strings"
	"sync"
	"testing"
)

func TestLookupEmbeddedV4(t *testing.T) {
	got := Lookup("223.104.70.139")
	if !strings.HasPrefix(got, "中国") {
		t.Fatalf("Lookup(223.104.70.139) = %q, want prefix 中国", got)
	}
	if got := Lookup("::ffff:114.114.114.114"); !strings.Contains(got, "江苏") {
		t.Fatalf("IPv4-mapped lookup = %q, want 江苏", got)
	}
	for _, ip := range []string{"127.0.0.1", "192.168.1.10", "10.0.0.1", "::1"} {
		if got := Lookup(ip); got != "内网" {
			t.Fatalf("Lookup(%s) = %q, want 内网", ip, got)
		}
	}
	if got := Lookup("not-an-ip"); got != "" {
		t.Fatalf("invalid ip should be empty, got %q", got)
	}
	if got := LookupCIDR("223.104.70.0/24"); !strings.HasPrefix(got, "中国") {
		t.Fatalf("LookupCIDR = %q", got)
	}
}

func TestFormat(t *testing.T) {
	cases := map[string]string{
		"中国|广东省|东莞市|移动|CN":                   "中国 广东省 东莞市 移动",
		"Australia|Queensland|Brisbane|0|AU": "Australia Queensland Brisbane",
		"Reserved|Reserved|Reserved|0|0":     "内网",
		"中国|0|0|0|CN":                        "中国",
		"中国|上海|上海|电信|CN":                     "中国 上海 电信",
	}
	for in, want := range cases {
		if got := Format(in); got != want {
			t.Errorf("Format(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLookupConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				Lookup("8.8.8.8")
				Lookup("1.1.1.1")
			}
		}()
	}
	wg.Wait()
}
