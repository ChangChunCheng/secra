package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// ConnectConfig tunes PostgreSQL connection pooling and startup retry behavior.
type ConnectConfig struct {
	DSN             string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	MaxRetries      int           // 0 means retry until context is cancelled.
	RetryInterval   time.Duration // Defaults to 2s when <= 0.
}

// DBWrapper wraps bun.DB and the underlying *sql.DB connection pool.
type DBWrapper struct {
	DB    *bun.DB
	sqlDB *sql.DB
}

// Connect establishes a PostgreSQL connection using Bun's pgdriver with context-aware retries.
func Connect(ctx context.Context, cfg ConnectConfig) (*DBWrapper, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("%w: postgres DSN is required", domain.ErrInvalidInput)
	}
	if cfg.MaxOpenConns <= 0 {
		cfg.MaxOpenConns = 25
	}
	if cfg.MaxIdleConns <= 0 {
		cfg.MaxIdleConns = 10
	}
	if cfg.ConnMaxLifetime <= 0 {
		cfg.ConnMaxLifetime = 30 * time.Minute
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 2 * time.Second
	}

	connector := pgdriver.NewConnector(pgdriver.WithDSN(cfg.DSN))
	sqlDB := sql.OpenDB(connector)
	sqlDB.SetMaxOpenConns(cfg.MaxOpenConns)
	sqlDB.SetMaxIdleConns(cfg.MaxIdleConns)
	sqlDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)

	attempt := 0
	for {
		attempt++
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := sqlDB.PingContext(pingCtx)
		cancel()
		if err == nil {
			break
		}

		if cfg.MaxRetries > 0 && attempt >= cfg.MaxRetries {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("connect postgres after %d attempts: %w", attempt, err)
		}

		select {
		case <-ctx.Done():
			_ = sqlDB.Close()
			return nil, fmt.Errorf("connect postgres cancelled: %w", ctx.Err())
		case <-time.After(cfg.RetryInterval):
		}
	}

	db := bun.NewDB(sqlDB, pgdialect.New())
	return &DBWrapper{DB: db, sqlDB: sqlDB}, nil
}

// ConnectFromConfig connects to PostgreSQL using AppConfig settings.
func ConnectFromConfig(ctx context.Context, cfg *config.AppConfig) (*DBWrapper, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: app config is nil", domain.ErrInvalidInput)
	}
	return Connect(ctx, ConnectConfig{
		DSN:           cfg.PostgresDSN,
		MaxRetries:    15,
		RetryInterval: 2 * time.Second,
	})
}

// NewDB connects to PostgreSQL, retrying until ready, and optionally checks core v2 tables.
func NewDB(dsn string, checkSchema bool) *DBWrapper {
	wrapper, err := Connect(context.Background(), ConnectConfig{
		DSN:           dsn,
		RetryInterval: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("failed to connect to database: %v", err)
	}

	if checkSchema {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		verifyV2Tables(ctx, wrapper.DB)
	}
	return wrapper
}

// Close closes the underlying SQL connection pool.
func (w *DBWrapper) Close() error {
	if w == nil || w.sqlDB == nil {
		return nil
	}
	return w.sqlDB.Close()
}

func verifyV2Tables(ctx context.Context, db *bun.DB) {
	required := []string{"users", "teams", "sources", "vulnerabilities", "advisories", "assets", "exposures"}
	for _, table := range required {
		var exists bool
		err := db.NewRaw(`
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = ?
			)`, table).Scan(ctx, &exists)
		if err != nil || !exists {
			log.Printf("warning: v2 table %q is missing or unreadable (err=%v)", table, err)
		}
	}
}

// mapPGError translates SQL/PostgreSQL driver errors into canonical domain sentinel errors.
func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	var pgErr pgdriver.Error
	if errors.As(err, &pgErr) {
		switch pgErr.Field('C') {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", domain.ErrConflict, pgErr.Field('M'))
		case "23503", "23514", "22P02": // foreign_key_violation, check_violation, invalid_text_representation
			return fmt.Errorf("%w: %s", domain.ErrInvalidInput, pgErr.Field('M'))
		}
	}
	return err
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilUUIDs(in []uuid.UUID) []uuid.UUID {
	if in == nil {
		return []uuid.UUID{}
	}
	return in
}

func nonNilMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	return in
}

func nonNilJSON(in json.RawMessage) json.RawMessage {
	if len(in) == 0 {
		return json.RawMessage(`{}`)
	}
	return in
}
