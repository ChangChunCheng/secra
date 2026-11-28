package migrate

import (
	"context"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/storage"
)

// DBFactory opens a PostgreSQL Bun DB connection and returns a cleanup callback.
type DBFactory func(ctx context.Context) (*bun.DB, func(), error)

func defaultDBFactory(ctx context.Context) (*bun.DB, func(), error) {
	cfg := config.Load()
	wrapper, err := storage.ConnectFromConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connect database: %w", err)
	}
	return wrapper.DB, func() { _ = wrapper.Close() }, nil
}

// NewMigrateCommand constructs the `secra migrate` subcommand tree (up, down, status).
func NewMigrateCommand() *cobra.Command {
	return NewMigrateCommandWithFactory(defaultDBFactory)
}

// NewMigrateCommandWithFactory constructs `secra migrate` with a custom DBFactory for testing.
func NewMigrateCommandWithFactory(factory DBFactory) *cobra.Command {
	if factory == nil {
		factory = defaultDBFactory
	}

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Manage embedded SECRA v2 PostgreSQL schema migrations",
	}
	cmd.AddCommand(
		newMigrateUpCmd(factory),
		newMigrateDownCmd(factory),
		newMigrateStatusCmd(factory),
	)
	return cmd
}

func newMigrateUpCmd(factory DBFactory) *cobra.Command {
	var seed bool

	cmd := &cobra.Command{
		Use:          "up",
		Short:        "Apply all pending embedded v2 SQL migrations",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			db, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			if cleanup != nil {
				defer cleanup()
			}

			applied, err := storage.MigrateUp(ctx, db)
			if err != nil {
				return fmt.Errorf("migrate up: %w", err)
			}

			out := cmd.OutOrStdout()
			if len(applied) == 0 {
				_, _ = fmt.Fprintln(out, "Database schema is already up to date.")
			} else {
				for _, m := range applied {
					_, _ = fmt.Fprintf(out, "Applied migration: %s\n", m)
				}
			}

			if seed {
				if err := storage.SeedDefaultSources(ctx, db); err != nil {
					return fmt.Errorf("seed default sources: %w", err)
				}
				_, _ = fmt.Fprintln(out, "Seeded built-in default Sources.")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&seed, "seed", true, "Idempotently seed built-in default Sources after migrating up")
	return cmd
}

func newMigrateDownCmd(factory DBFactory) *cobra.Command {
	var all bool

	cmd := &cobra.Command{
		Use:          "down",
		Short:        "Revert the latest applied v2 SQL migration (or all with --all)",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			db, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			if cleanup != nil {
				defer cleanup()
			}

			var reverted []string
			if all {
				reverted, err = storage.MigrateDown(ctx, db)
			} else {
				reverted, err = storage.MigrateDownOne(ctx, db)
			}
			if err != nil {
				return fmt.Errorf("migrate down: %w", err)
			}

			out := cmd.OutOrStdout()
			if len(reverted) == 0 {
				_, _ = fmt.Fprintln(out, "No applied migrations to revert.")
				return nil
			}
			for _, m := range reverted {
				_, _ = fmt.Fprintf(out, "Reverted migration: %s\n", m)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "Revert all applied migrations instead of only the latest one")
	return cmd
}

func newMigrateStatusCmd(factory DBFactory) *cobra.Command {
	return &cobra.Command{
		Use:          "status",
		Short:        "Display applied and pending embedded v2 SQL migrations",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			db, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			if cleanup != nil {
				defer cleanup()
			}

			infos, err := storage.MigrationStatus(ctx, db)
			if err != nil {
				return fmt.Errorf("migration status: %w", err)
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "VERSION\tNAME\tSTATUS\tAPPLIED_AT")
			for _, info := range infos {
				status := "pending"
				appliedAt := "-"
				if info.Applied {
					status = "applied"
					if info.AppliedAt != nil {
						appliedAt = info.AppliedAt.UTC().Format(time.RFC3339)
					}
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", info.Version, info.Name, status, appliedAt)
			}
			return tw.Flush()
		},
	}
}
