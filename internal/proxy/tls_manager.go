package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/model"
)

type certSnapshot struct {
	exact    map[string]*tls.Certificate
	wildcard map[string]*tls.Certificate // key: ".example.com"
	fallback *tls.Certificate
	count    int
}

type TLSManager struct {
	snap atomic.Pointer[certSnapshot]
}

func NewTLSManager() *TLSManager {
	tm := &TLSManager{}
	tm.snap.Store(&certSnapshot{
		exact:    map[string]*tls.Certificate{},
		wildcard: map[string]*tls.Certificate{},
	})
	return tm
}

// ParseCertMetadata validates a PEM cert/key pair and extracts SANs, expiry, and issuer.
func ParseCertMetadata(certPEM, keyPEM string) (domains []string, notAfter time.Time, issuer string, err error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("证书与私钥不匹配或格式错误: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, time.Time{}, "", errors.New("未解析到 X.509 证书")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("解析证书失败: %w", err)
	}
	seen := map[string]bool{}
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	for _, san := range leaf.DNSNames {
		add(san)
	}
	if len(domains) == 0 {
		add(leaf.Subject.CommonName)
	}
	issuer = leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	return domains, leaf.NotAfter.UTC(), issuer, nil
}

func (tm *TLSManager) Reload(certs []model.TLSCert) (loaded int, errs []string) {
	next := &certSnapshot{
		exact:    make(map[string]*tls.Certificate),
		wildcard: make(map[string]*tls.Certificate),
	}
	for _, item := range certs {
		if !item.Enabled {
			continue
		}
		pair, err := tls.X509KeyPair([]byte(item.CertPEM), []byte(item.KeyPEM))
		if err != nil {
			errs = append(errs, fmt.Sprintf("cert %s: %v", item.Name, err))
			continue
		}
		if len(pair.Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(pair.Certificate[0]); perr == nil {
				pair.Leaf = leaf
			}
		}
		cPtr := &pair
		if next.fallback == nil {
			next.fallback = cPtr
		}
		for _, d := range item.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" {
				continue
			}
			if strings.HasPrefix(d, "*.") {
				next.wildcard[d[1:]] = cPtr // ".ai-jd.vip"
			} else {
				next.exact[d] = cPtr
			}
		}
		next.count++
	}
	tm.snap.Store(next)
	return next.count, errs
}

func (tm *TLSManager) LoadedCount() int {
	s := tm.snap.Load()
	if s == nil {
		return 0
	}
	return s.count
}

func (tm *TLSManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := tm.snap.Load()
	if s == nil || s.count == 0 {
		return nil, errors.New("no TLS certificates configured")
	}
	host := strings.ToLower(strings.TrimSpace(hello.ServerName))
	if host != "" {
		if cert, ok := s.exact[host]; ok {
			return cert, nil
		}
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			suffix := host[idx:] // ".ai-jd.vip"
			if cert, ok := s.wildcard[suffix]; ok {
				return cert, nil
			}
		}
	}
	if s.fallback != nil {
		return s.fallback, nil
	}
	return nil, fmt.Errorf("no matching TLS certificate for %q", host)
}
