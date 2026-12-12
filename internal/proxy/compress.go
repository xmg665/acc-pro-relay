package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

// Client API gzip, equivalent to the nginx block:
//
//	gzip on;
//	gzip_min_length 1k;
//	gzip_comp_level 5;
//	gzip_vary on;
//	gzip_types text/plain text/css application/json application/javascript text/xml application/xml text/yaml application/x-yaml;
//
// Only responses the origin sent uncompressed are gzipped here; already-encoded
// upstream bodies (gzip/br) pass through untouched.

var gzipWriterPools [10]sync.Pool // index = compression level 1..9

func getGzipWriter(w io.Writer, level int) *gzip.Writer {
	if level < gzip.BestSpeed || level > gzip.BestCompression {
		level = 5
	}
	if v := gzipWriterPools[level].Get(); v != nil {
		gz := v.(*gzip.Writer)
		gz.Reset(w)
		return gz
	}
	gz, _ := gzip.NewWriterLevel(w, level)
	return gz
}

func putGzipWriter(gz *gzip.Writer, level int) {
	if level < gzip.BestSpeed || level > gzip.BestCompression {
		level = 5
	}
	gzipWriterPools[level].Put(gz)
}

// gzipBytes compresses b at the configured level.
func gzipBytes(b []byte, level int) []byte {
	var buf bytes.Buffer
	buf.Grow(len(b) / 3)
	gz := getGzipWriter(&buf, level)
	_, _ = gz.Write(b)
	_ = gz.Close()
	putGzipWriter(gz, level)
	return buf.Bytes()
}

// clientAcceptsGzip reports whether Accept-Encoding allows gzip (q > 0).
func clientAcceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, params, _ := strings.Cut(part, ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "gzip" && name != "*" {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ReplaceAll(strings.TrimSpace(params), " ", ""), "q="); ok {
			if f, err := strconv.ParseFloat(q, 64); err == nil && f <= 0 {
				if name == "gzip" {
					return false
				}
				continue
			}
		}
		return true
	}
	return false
}

// gzipTypeEligible reports whether the response content type is listed in gzip_types.
func gzipTypeEligible(h http.Header, gs model.GlobalSettings) bool {
	if !gs.GzipEnabled {
		return false
	}
	ct := strings.TrimSpace(h.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	}
	types := gs.GzipTypes
	if len(types) == 0 {
		types = model.DefaultGzipTypes
	}
	for _, t := range types {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == mt || t == "*" {
			return true
		}
		if strings.HasSuffix(t, "/*") && strings.HasPrefix(mt, strings.TrimSuffix(t, "*")) {
			return true
		}
	}
	return false
}

// responseCompressible checks header-level conditions (type, encoding, status, no-transform).
// length is the known body size, or -1 when unknown (streamed / chunked).
func responseCompressible(status int, h http.Header, gs model.GlobalSettings, length int64) bool {
	if !gzipTypeEligible(h, gs) {
		return false
	}
	if status < 200 || status == http.StatusNoContent || status == http.StatusPartialContent ||
		status == http.StatusNotModified {
		return false
	}
	if ce := strings.TrimSpace(h.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return false
	}
	if h.Get("Content-Range") != "" {
		return false
	}
	if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		return false
	}
	if length >= 0 && length < int64(gs.GzipMinLength) {
		return false
	}
	return true
}

// addVaryAcceptEncoding implements gzip_vary on.
func addVaryAcceptEncoding(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "*" || strings.EqualFold(tok, "Accept-Encoding") {
				return
			}
		}
	}
	h.Add("Vary", "Accept-Encoding")
}

// markGzipped sets encoding headers after deciding to compress a response.
func markGzipped(h http.Header) {
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	h.Del("Accept-Ranges")
	// A compressed representation is no longer byte-identical: weaken strong ETags (nginx behaviour).
	if et := h.Get("ETag"); et != "" && !strings.HasPrefix(et, "W/") {
		h.Set("ETag", "W/"+et)
	}
}

// gzipResponseWriter streams a gzip-compressed body to the client.
type gzipResponseWriter struct {
	w     http.ResponseWriter
	gz    *gzip.Writer
	level int
	n     int64 // compressed bytes written to the client
}

type countingWriter struct {
	w io.Writer
	n *int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	*c.n += int64(n)
	return n, err
}

func newGzipResponseWriter(w http.ResponseWriter, level int) *gzipResponseWriter {
	g := &gzipResponseWriter{w: w, level: level}
	g.gz = getGzipWriter(countingWriter{w: w, n: &g.n}, level)
	return g
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) { return g.gz.Write(p) }

func (g *gzipResponseWriter) Flush() {
	_ = g.gz.Flush()
	if f, ok := g.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Close finishes the gzip stream and returns compressed bytes written.
func (g *gzipResponseWriter) Close() int64 {
	_ = g.gz.Close()
	putGzipWriter(g.gz, g.level)
	return g.n
}
