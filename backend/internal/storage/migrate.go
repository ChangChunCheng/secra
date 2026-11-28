package storage

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"

	v2migrations "github.com/ChangChunCheng/secra/migrations/v2"
)

const migrationsTable = "schema_migrations_v2"

// MigrationInfo describes a discovered v2 SQL migration and its application state.
type MigrationInfo struct {
	Version   string
	Name      string
	Applied   bool
	AppliedAt *time.Time
}

type migrationFile struct {
	version string
	name    string
	upSQL   string
	downSQL string
}

func ensureMigrationsTable(ctx context.Context, db *bun.DB) error {
	_, err := db.ExecContext(ctx, fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			version    TEXT PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`, migrationsTable))
	return err
}

func loadEmbeddedMigrations() ([]migrationFile, error) {
	entries, err := fs.ReadDir(v2migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded v2 migrations: %w", err)
	}

	byVersion := make(map[string]*migrationFile)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filename := entry.Name()
		var (
			isUp  bool
			clean string
		)
		switch {
		case strings.HasSuffix(filename, ".up.sql"):
			isUp = true
			clean = strings.TrimSuffix(filename, ".up.sql")
		case strings.HasSuffix(filename, ".down.sql"):
			isUp = false
			clean = strings.TrimSuffix(filename, ".down.sql")
		default:
			continue
		}

		parts := strings.SplitN(clean, "_", 2)
		version := parts[0]
		name := clean
		if len(parts) == 2 {
			name = parts[1]
		}

		raw, err := fs.ReadFile(v2migrations.FS, filename)
		if err != nil {
			return nil, fmt.Errorf("read migration file %s: %w", filename, err)
		}

		mf, ok := byVersion[version]
		if !ok {
			mf = &migrationFile{version: version, name: name}
			byVersion[version] = mf
		}
		if isUp {
			mf.upSQL = string(raw)
		} else {
			mf.downSQL = string(raw)
		}
	}

	result := make([]migrationFile, 0, len(byVersion))
	for _, mf := range byVersion {
		result = append(result, *mf)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].version < result[j].version
	})
	return result, nil
}

func appliedMigrationMap(ctx context.Context, db *bun.DB) (map[string]time.Time, error) {
	type row struct {
		Version   string    `bun:"version"`
		AppliedAt time.Time `bun:"applied_at"`
	}
	var rows []row
	err := db.NewRaw(fmt.Sprintf(`SELECT version, applied_at FROM %s ORDER BY version ASC`, migrationsTable)).Scan(ctx, &rows)
	if err != nil {
		return nil, err
	}
	res := make(map[string]time.Time, len(rows))
	for _, r := range rows {
		res[r.Version] = r.AppliedAt
	}
	return res, nil
}

// MigrateUp applies all pending embedded v2 SQL migrations in ascending version order.
func MigrateUp(ctx context.Context, db *bun.DB) ([]string, error) {
	if err := ensureMigrationsTable(ctx, db); err != nil {
		return nil, fmt.Errorf("ensure %s table: %w", migrationsTable, err)
	}

	files, err := loadEmbeddedMigrations()
	if err != nil {
		return nil, err
	}
	applied, err := appliedMigrationMap(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}

	var executed []string
	for _, mf := range files {
		if _, ok := applied[mf.version]; ok {
			continue
		}
		if strings.TrimSpace(mf.upSQL) == "" {
			return executed, fmt.Errorf("migration %s_%s has empty up SQL", mf.version, mf.name)
		}

		err := db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
			if _, err := tx.ExecContext(ctx, mf.upSQL); err != nil {
				return fmt.Errorf("execute up migration %s_%s: %w", mf.version, mf.name, err)
			}
			_, err := tx.ExecContext(ctx,
				fmt.Sprintf(`INSERT INTO %s (version, name) VALUES (?, ?)`, migrationsTable),
				mf.version, mf.name,
			)
			return err
		})
		if err != nil {
			return executed, err
		}
		executed = append(executed, mf.version+"_"+mf.name)
	}
	return executed, nil
}

// MigrateDown reverts all applied embedded v2 SQL migrations in descending version order.
func MigrateDown(ctx context.Context, db *bun.DB) ([]string, error) {
	return migrateDownSteps(ctx, db, 0)
}

// MigrateDownOne reverts only the most recently applied embedded v2 SQL migration.
func MigrateDownOne(ctx context.Context, db *bun.DB) ([]string, error) {
	return migrateDownSteps(ctx, db, 1)
}

func migrateDownSteps(ctx context.Context, db *bun.DB, maxSteps int) ([]string, error) {
	if err := ensureMigrationsTable(ctx, db); err != nil {
		return nil, fmt.Errorf("ensure %s table: %w", migrationsTable, err)
	}

	files, err := loadEmbeddedMigrations()
	if err != nil {
		return nil, err
	}
	applied, err := appliedMigrationMap(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}

	var reverted []string
	for i := len(files) - 1; i >= 0; i-- {
		if maxSteps > 0 && len(reverted) >= maxSteps {
			break
		}
		mf := files[i]
		if _, ok := applied[mf.version]; !ok {
			continue
		}
		if strings.TrimSpace(mf.downSQL) == "" {
			return reverted, fmt.Errorf("migration %s_%s has empty down SQL", mf.version, mf.name)
		}

		err := db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
			if _, err := tx.ExecContext(ctx, mf.downSQL); err != nil {
				return fmt.Errorf("execute down migration %s_%s: %w", mf.version, mf.name, err)
			}
			_, err := tx.ExecContext(ctx,
				fmt.Sprintf(`DELETE FROM %s WHERE version = ?`, migrationsTable),
				mf.version,
			)
			return err
		})
		if err != nil {
			return reverted, err
		}
		reverted = append(reverted, mf.version+"_"+mf.name)
	}
	return reverted, nil
}

// MigrationStatus returns the status of every embedded v2 SQL migration.
func MigrationStatus(ctx context.Context, db *bun.DB) ([]MigrationInfo, error) {
	if err := ensureMigrationsTable(ctx, db); err != nil {
		return nil, fmt.Errorf("ensure %s table: %w", migrationsTable, err)
	}

	files, err := loadEmbeddedMigrations()
	if err != nil {
		return nil, err
	}
	applied, err := appliedMigrationMap(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}

	status := make([]MigrationInfo, 0, len(files))
	for _, mf := range files {
		info := MigrationInfo{
			Version: mf.version,
			Name:    mf.name,
		}
		if ts, ok := applied[mf.version]; ok {
			t := ts
			info.Applied = true
			info.AppliedAt = &t
		}
		status = append(status, info)
	}
	return status, nil
}
