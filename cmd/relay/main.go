package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/admin"
	"github.com/xmg665/acc-pro-relay/internal/config"
	"github.com/xmg665/acc-pro-relay/internal/geoip"
	"github.com/xmg665/acc-pro-relay/internal/proxy"
	"github.com/xmg665/acc-pro-relay/internal/store"
	"github.com/xmg665/acc-pro-relay/web"
)

var version = "dev"

func main() {
	cfg := config.LoadFromEnv()
	showVersion := false

	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.StringVar(&cfg.AdminAddr, "admin-addr", cfg.AdminAddr, "Admin Web UI listen address (e.g. :19090)")
	flag.StringVar(&cfg.HTTPAddr, "http-addr", cfg.HTTPAddr, "Public HTTP proxy listen address (e.g. :80 or :18080, empty to disable)")
	flag.StringVar(&cfg.HTTPSAddr, "https-addr", cfg.HTTPSAddr, "Public HTTPS proxy listen address (e.g. :443 or :18443, empty to disable)")
	flag.StringVar(&cfg.DBPath, "db", cfg.DBPath, "SQLite database path")
	flag.StringVar(&cfg.AdminUser, "admin-user", cfg.AdminUser, "Initial admin username")
	flag.StringVar(&cfg.AdminPassword, "admin-pass", cfg.AdminPassword, "Initial admin password")
	flag.StringVar(&cfg.AdminPath, "admin-path", cfg.AdminPath, "Optional secret admin URL prefix (e.g. /secret)")
	flag.Parse()

	if showVersion {
		fmt.Println("acc-pro-relay", version)
		return
	}

	cfg.Version = version
	cfg.AdminPath = strings.TrimRight(strings.TrimSpace(cfg.AdminPath), "/")

	st, err := store.Open(cfg.DBPath, cfg)
	if err != nil {
		log.Fatalf("failed to open store: %v", err)
	}
	defer st.Close()

	// Offline IP geolocation (ip2region). Warm it up in the background so the
	// first page load of the online-IP view doesn't pay the db decompress cost.
	geoip.Configure(filepath.Dir(cfg.DBPath))
	go geoip.Lookup("1.1.1.1")

	eng := proxy.NewEngine()
	defer eng.Close()

	routes, err := st.ListRoutes()
	if err != nil {
		log.Fatalf("load routes: %v", err)
	}
	settings, err := st.GetSettings()
	if err != nil {
		log.Fatalf("load settings: %v", err)
	}
	certs, err := st.ListCerts(true)
	if err != nil {
		log.Fatalf("load certs: %v", err)
	}
	activeCount, warnings := eng.Reload(routes, settings, certs)
	if bans, berr := st.ListBannedIPs(); berr == nil {
		eng.ReloadBans(bans)
	}
	for _, w := range warnings {
		log.Printf("[WARN] %s", w)
	}

	staticFS, err := web.StaticFS()
	if err != nil {
		log.Fatalf("load embedded static ui: %v", err)
	}
	adminSrv := admin.NewServer(cfg, st, eng, staticFS)

	servers := make([]*http.Server, 0, 3)

	// 1. Admin control plane server
	adminHTTP := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           adminSrv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	servers = append(servers, adminHTTP)
	go func() {
		if err := adminHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("admin server failed on %s: %v", cfg.AdminAddr, err)
		}
	}()

	// 2. Public HTTP proxy server
	if strings.TrimSpace(cfg.HTTPAddr) != "" {
		httpProxy := &http.Server{
			Addr:              cfg.HTTPAddr,
			Handler:           eng.Handler(false),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, httpProxy)
		go func() {
			if err := httpProxy.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("HTTP proxy failed on %s: %v", cfg.HTTPAddr, err)
			}
		}()
	}

	// 3. Public HTTPS proxy server (dynamic multi-domain SNI hot-reload!)
	if strings.TrimSpace(cfg.HTTPSAddr) != "" {
		httpsProxy := &http.Server{
			Addr:              cfg.HTTPSAddr,
			Handler:           eng.Handler(true),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: eng.TLSManager().GetCertificate,
			},
		}
		servers = append(servers, httpsProxy)
		go func() {
			if err := httpsProxy.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("HTTPS proxy failed on %s: %v", cfg.HTTPSAddr, err)
			}
		}()
	}

	log.Println("=======================================================")
	log.Println("  acc-pro-relay 在线反代与边缘加速面板已启动")
	log.Printf("  管理后台:  http://localhost%s%s", cfg.AdminAddr, cfg.AdminPath)
	if cfg.HTTPAddr != "" {
		log.Printf("  HTTP 反代: %s", cfg.HTTPAddr)
	}
	if cfg.HTTPSAddr != "" {
		log.Printf("  HTTPS反代: %s (动态 SNI 热加载)", cfg.HTTPSAddr)
	}
	log.Printf("  数据库:    %s (已加载 %d 条活跃路由, %d 张证书)", cfg.DBPath, activeCount, eng.TLSManager().LoadedCount())
	log.Printf("  默认管理员: %s (首次启动自动初始化，请及时改密)", cfg.AdminUser)
	log.Println("=======================================================")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("正在优雅关闭所有监听端口...")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
	eng.Close()
}
