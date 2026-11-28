package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Build information injected via -ldflags.
var (
	Version   = "dev"
	BuildDate = "unknown"
	Commit    = "none"
	BuiltBy   = "unknown"
	OS        = "unknown"
	Arch      = "unknown"
)

// JWTConfig configures HS256 session JWT issuance and verification.
type JWTConfig struct {
	Secret string
	Expiry time.Duration
}

// CollectorConfig configures the multi-source Collector engine and optional upstream credentials.
type CollectorConfig struct {
	Enabled           bool
	BackfillDays      int
	NVDAPIKey         string
	CiscoClientID     string
	CiscoClientSecret string
}

// SMTPConfig configures optional default SMTP settings for Email Notification Channels.
type SMTPConfig struct {
	Host       string
	Port       int
	User       string
	Pass       string
	From       string
	Encryption string // SSL | STARTTLS | NONE
}

// AppConfig holds unified SECRA v2 server and CLI configuration loaded from environment variables.
type AppConfig struct {
	GRPCPort    string
	HTTPPort    string
	PostgresDSN string

	JWTConfig JWTConfig

	DefaultAdminUsername string
	DefaultAdminPassword string

	AutoMigrate        bool
	CORSAllowedOrigins []string

	Collector CollectorConfig
	SMTP      SMTPConfig
}

// Load parses environment variables (and optional .env file) into AppConfig with safe v2 defaults.
func Load() *AppConfig {
	_ = godotenv.Load()

	postgresDSN := getEnv("POSTGRES_DSN", "")
	if postgresDSN == "" {
		postgresUser := getEnv("POSTGRES_USER", "postgres")
		postgresPass := getEnv("POSTGRES_PASSWORD", "postgres")
		postgresDB := getEnv("POSTGRES_DB", "secra")
		postgresHost := getEnv("POSTGRES_HOST", "localhost")
		postgresPort := getEnv("POSTGRES_PORT", "5432")
		postgresDSN = fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
			postgresUser, postgresPass, postgresHost, postgresPort, postgresDB)
	}

	jwtExpiry := getDurationEnv("JWT_EXPIRY", 24*time.Hour)
	backfillDays := getIntEnv("COLLECTOR_BACKFILL_DAYS", 90)
	if backfillDays <= 0 {
		backfillDays = 90
	}

	smtpPort := getIntEnv("SMTP_PORT", 587)
	if smtpPort <= 0 {
		smtpPort = 587
	}

	return &AppConfig{
		GRPCPort:    getEnv("GRPC_PORT", ":50051"),
		HTTPPort:    getEnv("HTTP_PORT", ":8080"),
		PostgresDSN: postgresDSN,
		JWTConfig: JWTConfig{
			Secret: getEnv("JWT_SECRET", "change-me-in-production"),
			Expiry: jwtExpiry,
		},
		DefaultAdminUsername: getEnv("SECRA_ADMIN_USER", "admin"),
		DefaultAdminPassword: getEnv("SECRA_ADMIN_PWD", "admin"),
		AutoMigrate:          getBoolEnv("AUTO_MIGRATE", true),
		CORSAllowedOrigins:   getCSVEnv("CORS_ALLOWED_ORIGINS"),
		Collector: CollectorConfig{
			Enabled:           getBoolEnv("COLLECTOR_ENABLED", true),
			BackfillDays:      backfillDays,
			NVDAPIKey:         strings.TrimSpace(getEnv("NVD_API_KEY", "")),
			CiscoClientID:     strings.TrimSpace(getEnv("CISCO_CLIENT_ID", "")),
			CiscoClientSecret: strings.TrimSpace(getEnv("CISCO_CLIENT_SECRET", "")),
		},
		SMTP: SMTPConfig{
			Host:       strings.TrimSpace(getEnv("SMTP_HOST", "")),
			Port:       smtpPort,
			User:       strings.TrimSpace(getEnv("SMTP_USER", "")),
			Pass:       getEnv("SMTP_PASS", ""),
			From:       strings.TrimSpace(getEnv("SMTP_FROM", "noreply@secra.local")),
			Encryption: strings.ToUpper(strings.TrimSpace(getEnv("SMTP_ENCRYPTION", "STARTTLS"))),
		},
	}
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func getBoolEnv(key string, fallback bool) bool {
	if value, ok := os.LookupEnv(key); ok {
		b, err := strconv.ParseBool(strings.TrimSpace(value))
		if err == nil {
			return b
		}
	}
	return fallback
}

func getIntEnv(key string, fallback int) int {
	if value, ok := os.LookupEnv(key); ok {
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err == nil {
			return n
		}
	}
	return fallback
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	if value, ok := os.LookupEnv(key); ok {
		d, err := time.ParseDuration(strings.TrimSpace(value))
		if err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

func getCSVEnv(key string) []string {
	raw := strings.TrimSpace(getEnv(key, ""))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
