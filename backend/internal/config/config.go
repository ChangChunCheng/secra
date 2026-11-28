package config

import (
	"fmt"
	"os"
	"strconv"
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

type JWTConfig struct {
	Secret string
	Expiry time.Duration
}

type AppConfig struct {
	GRPCPort    string
	HTTPPort    string
	PostgresDSN string

	JWTConfig JWTConfig

	DefaultAdminUsername string
	DefaultAdminPassword string

	AutoMigrate bool
}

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

	return &AppConfig{
		GRPCPort:    getEnv("GRPC_PORT", ":50051"),
		HTTPPort:    getEnv("HTTP_PORT", ":8080"),
		PostgresDSN: postgresDSN,
		JWTConfig: JWTConfig{
			Secret: getEnv("JWT_SECRET", "change-me-in-production"),
			Expiry: 24 * time.Hour,
		},
		DefaultAdminUsername: getEnv("SECRA_ADMIN_USER", "admin"),
		DefaultAdminPassword: getEnv("SECRA_ADMIN_PWD", "admin"),
		AutoMigrate:          getBoolEnv("AUTO_MIGRATE", true),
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
		b, err := strconv.ParseBool(value)
		if err == nil {
			return b
		}
	}
	return fallback
}
