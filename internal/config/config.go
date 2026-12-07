package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	AdminAddr      string // Control plane listen address (e.g. ":19090")
	HTTPAddr       string // Public HTTP proxy listen address (e.g. ":80" or ":18080", "" disables)
	HTTPSAddr      string // Public HTTPS proxy listen address (e.g. ":443" or ":18443", "" disables)
	DBPath         string // SQLite database file path
	AdminUser      string // Initial admin username (seeded on first boot)
	AdminPassword  string // Initial admin password (seeded on first boot)
	AdminPath      string // Optional secret admin entry path prefix (default "")
	SecureCookie   bool
	MaxBodyMB      int64
	Version        string
}

func LoadFromEnv() Config {
	return Config{
		AdminAddr:     envOrDefault("RELAY_ADMIN_ADDR", ":19090"),
		HTTPAddr:      envOrDefault("RELAY_HTTP_ADDR", ":18080"),
		HTTPSAddr:     envOrDefault("RELAY_HTTPS_ADDR", ""),
		DBPath:        envOrDefault("RELAY_DB_PATH", "./data/relay.db"),
		AdminUser:     envOrDefault("RELAY_ADMIN_USER", "admin"),
		AdminPassword: envOrDefault("RELAY_ADMIN_PASSWORD", "Admin@123456"),
		AdminPath:     strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_ADMIN_PATH")), "/"),
		SecureCookie:  envBoolOrDefault("RELAY_SECURE_COOKIE", false),
		MaxBodyMB:     int64(envIntOrDefault("RELAY_MAX_BODY_MB", 50)),
	}
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envIntOrDefault(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	return def
}

func envBoolOrDefault(k string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
