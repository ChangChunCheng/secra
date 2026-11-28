package mcp

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	mcptransport "github.com/ChangChunCheng/secra/internal/transport/mcp"
)

const defaultRemoteMCPURL = "http://127.0.0.1:8080/mcp"

// DirectServerFactory constructs an in-process MCP Server + authenticated Principal for `--direct` mode.
type DirectServerFactory func(ctx context.Context, rawToken string, logger *slog.Logger) (*mcptransport.Server, *auth.Principal, func(), error)

// Options injects optional dependencies for testing `secra mcp stdio`.
type Options struct {
	DirectFactory DirectServerFactory
	HTTPClient    *http.Client
}

// NewMCPCommand constructs the `secra mcp` subcommand tree (`secra mcp stdio`).
func NewMCPCommand() *cobra.Command {
	return NewMCPCommandWithOptions(Options{})
}

// NewMCPCommandWithOptions constructs `secra mcp` with injectable factories for testing.
func NewMCPCommandWithOptions(opts Options) *cobra.Command {
	if opts.DirectFactory == nil {
		opts.DirectFactory = defaultDirectServerFactory
	}

	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run SECRA native Model Context Protocol (MCP) transports for LLM Agents",
	}
	cmd.AddCommand(newMCPStdioCmd(opts))
	return cmd
}

func newMCPStdioCmd(opts Options) *cobra.Command {
	var (
		remoteURL string
		token     string
		direct    bool
		timeout   time.Duration
	)

	cmd := &cobra.Command{
		Use:   "stdio",
		Short: "Run SECRA MCP server over stdio (remote HTTP proxy or direct local Postgres mode)",
		Long: "Speak MCP JSON-RPC 2.0 over stdin/stdout (diagnostics logged only to stderr).\n\n" +
			"Modes:\n" +
			"  1. Remote proxy mode (default): forwards requests over Streamable HTTP to /mcp.\n" +
			"     secra mcp stdio --url http://server:8080/mcp --token secra_...\n" +
			"  2. Direct local mode (--direct): connects directly to PostgreSQL via env config,\n" +
			"     authenticates the Scoped API Token, and runs the in-process MCP server.\n" +
			"     secra mcp stdio --direct --token secra_...",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			rawToken := strings.TrimSpace(token)
			if rawToken == "" {
				rawToken = strings.TrimSpace(os.Getenv("SECRA_API_TOKEN"))
			}
			if rawToken == "" {
				return fmt.Errorf("%w: --token (or SECRA_API_TOKEN) is required", domain.ErrInvalidInput)
			}

			errOut := cmd.ErrOrStderr()
			logger := slog.New(slog.NewTextHandler(errOut, &slog.HandlerOptions{
				Level: slog.LevelInfo,
			}))

			if direct {
				srv, principal, cleanup, err := opts.DirectFactory(ctx, rawToken, logger)
				if err != nil {
					return err
				}
				if cleanup != nil {
					defer cleanup()
				}
				return mcptransport.ServeStdio(ctx, srv, principal, cmd.InOrStdin(), cmd.OutOrStdout(), errOut)
			}

			endpoint := strings.TrimSpace(remoteURL)
			if endpoint == "" {
				endpoint = strings.TrimSpace(os.Getenv("SECRA_MCP_URL"))
			}
			if endpoint == "" {
				endpoint = defaultRemoteMCPURL
			}

			httpClient := opts.HTTPClient
			if httpClient == nil {
				if timeout <= 0 {
					timeout = 60 * time.Second
				}
				httpClient = &http.Client{Timeout: timeout}
			}

			return mcptransport.ServeStdioProxy(
				ctx,
				endpoint,
				rawToken,
				httpClient,
				cmd.InOrStdin(),
				cmd.OutOrStdout(),
				errOut,
			)
		},
	}

	cmd.Flags().StringVar(&remoteURL, "url", "", "Remote SECRA Streamable HTTP MCP URL (env: SECRA_MCP_URL, default: http://127.0.0.1:8080/mcp)")
	cmd.Flags().StringVar(&token, "token", "", "Scoped API Token (secra_...) or JWT (env: SECRA_API_TOKEN)")
	cmd.Flags().BoolVar(&direct, "direct", false, "Connect directly to PostgreSQL and run the in-process MCP server over stdio")
	cmd.Flags().DurationVar(&timeout, "timeout", 60*time.Second, "HTTP request timeout in remote proxy mode")
	return cmd
}

func defaultDirectServerFactory(ctx context.Context, rawToken string, logger *slog.Logger) (*mcptransport.Server, *auth.Principal, func(), error) {
	cfg := config.Load()

	dbWrapper, err := storage.ConnectFromConfig(ctx, cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect postgres: %w", err)
	}
	cleanup := func() { _ = dbWrapper.Close() }

	repos := storage.NewRepositories(dbWrapper.DB)
	jwtMgr, err := auth.NewJWTManager(cfg.JWTConfig.Secret, cfg.JWTConfig.Expiry)
	if err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("init jwt manager: %w", err)
	}
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)
	auditLogger := auth.NewAuditLogger(repos.AuditLogs)

	principal, err := authenticator.AuthenticateBearer(ctx, "Bearer "+rawToken)
	if err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("authenticate token: %w", err)
	}

	eventBus := domain.NewInMemoryEventBus()
	searchProvider := search.NewPostgresSearchProvider(dbWrapper.DB)
	dossierSvc := service.NewDossierService(service.DossierServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
	})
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

	advisorySvc := service.NewAdvisoryService(pipeline, repos.Advisories, repos.AuditLogs)
	vulnSvc := service.NewVulnerabilityService(service.VulnerabilityServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		CollectorRuns:   repos.CollectorRuns,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
		AuditLogs:       repos.AuditLogs,
		Searcher:        searchProvider,
		DossierBuilder:  dossierSvc,
	})
	assetSvc := service.NewAssetService(service.AssetServiceDeps{
		Assets:    repos.Assets,
		Exposures: repos.Exposures,
		Teams:     repos.Teams,
		Triage:    repos.Triage,
		AuditLogs: repos.AuditLogs,
		Matcher:   matcher,
		EventBus:  eventBus,
	})

	srv := mcptransport.NewServer(mcptransport.ServerDeps{
		Vulnerabilities: vulnSvc,
		Advisories:      advisorySvc,
		Assets:          assetSvc,
		Teams:           repos.Teams,
		Searcher:        searchProvider,
		Authenticator:   authenticator,
		Audit:           auditLogger,
		ServerVersion:   config.Version,
		Logger:          logger,
	})

	return srv, principal, cleanup, nil
}
