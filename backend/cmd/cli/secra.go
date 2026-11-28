package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/cmd/cli/backfill"
	"github.com/ChangChunCheng/secra/cmd/cli/health"
	mcpcli "github.com/ChangChunCheng/secra/cmd/cli/mcp"
	"github.com/ChangChunCheng/secra/cmd/cli/migrate"
	"github.com/ChangChunCheng/secra/cmd/cli/user"
	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/cisa"
	"github.com/ChangChunCheng/secra/internal/collector/cisco"
	"github.com/ChangChunCheng/secra/internal/collector/euvd"
	"github.com/ChangChunCheng/secra/internal/collector/f5"
	"github.com/ChangChunCheng/secra/internal/collector/fortinet"
	"github.com/ChangChunCheng/secra/internal/collector/generic"
	"github.com/ChangChunCheng/secra/internal/collector/jvn"
	"github.com/ChangChunCheng/secra/internal/collector/nvd"
	"github.com/ChangChunCheng/secra/internal/collector/twcert"
	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func main() {
	rootCmd := newRootCommand()
	if err := rootCmd.Execute(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "secra",
		Short:         "SECRA v2 vulnerability intelligence CLI",
		SilenceErrors: true,
	}

	rootCmd.AddCommand(
		migrate.NewMigrateCommand(),
		user.NewUserCommand(),
		user.NewTokenCommand(),
		backfill.NewBackfillCommand(defaultBackfillRunnerFactory),
		mcpcli.NewMCPCommand(),
		health.NewHealthCommand(),
		newVersionCommand(),
	)

	return rootCmd
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print SECRA build version information",
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secra %s (commit %s, built %s, %s/%s)\n",
				config.Version, config.Commit, config.BuildDate, config.OS, config.Arch)
		},
	}
}

func defaultBackfillRunnerFactory(ctx context.Context) (backfill.BackfillRunner, func(), error) {
	cfg := config.Load()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	dbWrapper, err := storage.ConnectFromConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connect postgres: %w", err)
	}
	cleanup := func() { _ = dbWrapper.Close() }

	if err := storage.SeedDefaultSources(ctx, dbWrapper.DB); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("seed default sources: %w", err)
	}

	repos := storage.NewRepositories(dbWrapper.DB)
	eventBus := domain.NewInMemoryEventBus()

	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        eventBus,
	})

	matcher := matching.NewEngine(matching.EngineDeps{
		Assets:          repos.Assets,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})
	matcher.RegisterEventHandlers(eventBus)

	httpClient := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		HostLimits: map[string]collector.HostRateLimit{
			"euvdservices.enisa.europa.eu": euvd.DefaultRateLimit,
			"jvndb.jvn.jp":                 jvn.DefaultRateLimit,
			"www.twcert.org.tw":            twcert.DefaultRateLimit,
		},
	})

	registry := collector.NewRegistry()
	builtIns := []collector.Collector{
		nvd.New(httpClient, nvd.Config{APIKey: cfg.Collector.NVDAPIKey}),
		cisa.NewKEV(httpClient, cisa.KEVConfig{}),
		cisa.NewAdvisories(httpClient, cisa.AdvisoriesConfig{}),
		euvd.New(euvd.Config{HTTPClient: httpClient, Logger: logger}),
		jvn.New(jvn.Config{HTTPClient: httpClient, Logger: logger}),
		twcert.New(twcert.Config{HTTPClient: httpClient, Logger: logger}),
		cisco.New(httpClient, cisco.Config{
			ClientID:     cfg.Collector.CiscoClientID,
			ClientSecret: cfg.Collector.CiscoClientSecret,
		}),
		fortinet.New(httpClient, fortinet.Config{}),
		f5.New(httpClient, f5.Config{}),
	}
	for _, col := range builtIns {
		if err := registry.Register(col); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("register collector %q: %w", col.Slug(), err)
		}
	}
	if err := registry.RegisterFactory(generic.ProtocolCSAF20, generic.NewCSAFFactory(httpClient)); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("register csaf_2_0 factory: %w", err)
	}
	if err := registry.RegisterFactory(generic.ProtocolRSS, generic.NewRSSFactory(httpClient)); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("register rss factory: %w", err)
	}
	if err := registry.RegisterFactory(generic.ProtocolAtom, generic.NewRSSFactory(httpClient)); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("register atom factory: %w", err)
	}

	scheduler := collector.NewScheduler(collector.SchedulerDeps{
		Registry:            registry,
		Sources:             repos.Sources,
		Runs:                repos.CollectorRuns,
		Pipeline:            pipeline,
		Logger:              logger,
		DefaultBackfillDays: cfg.Collector.BackfillDays,
	})

	return scheduler, cleanup, nil
}
