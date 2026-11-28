package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/encoding/protojson"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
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
	"github.com/ChangChunCheng/secra/internal/notify"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	grpctransport "github.com/ChangChunCheng/secra/internal/transport/grpc"
	mcptransport "github.com/ChangChunCheng/secra/internal/transport/mcp"
)

// AppOptions customizes unified SECRA v2 server startup and extension seams.
type AppOptions struct {
	Config            *config.AppConfig
	Logger            *slog.Logger
	DisableCollectors bool

	// AlertServiceServer is the clean extension seam for wiring M3-2's AlertHandler.
	// When nil, &secrav2.UnimplementedAlertServiceServer{} is registered.
	AlertServiceServer secrav2.AlertServiceServer

	// RegisterExtraGRPC is an optional callback invoked after core services are wired
	// and before listeners begin serving, allowing extension modules (such as M3-2 Alert Engine)
	// to attach EventBus/Matcher callbacks and register custom gRPC/Gateway handlers.
	RegisterExtraGRPC func(ctx context.Context, grpcSrv *grpc.Server, gwMux *runtime.ServeMux, grpcConn *grpc.ClientConn, app *App) error
}

// App owns the full SECRA v2 dependency graph and server lifecycle (gRPC + REST Gateway + MCP + Collectors).
type App struct {
	Config *config.AppConfig
	Logger *slog.Logger

	DB       *storage.DBWrapper
	Repos    *storage.Repositories
	EventBus *domain.InMemoryEventBus

	AuthProvider  auth.AuthProvider
	JWTManager    *auth.JWTManager
	TokenManager  *auth.TokenManager
	Authenticator *auth.Authenticator
	AuditLogger   *auth.AuditLogger

	SearchProvider  *search.PostgresSearchProvider
	DossierService  *service.DossierService
	Pipeline        *ingest.Pipeline
	Matcher         *matching.Engine
	AlertEngine     *notify.Engine
	DigestScheduler *notify.DigestScheduler

	CollectorRegistry *collector.Registry
	Scheduler         *collector.Scheduler

	AuthService          *service.AuthService
	TeamService          *service.TeamService
	SourceService        *service.SourceService
	AdvisoryService      *service.AdvisoryService
	VulnerabilityService *service.VulnerabilityService
	AssetService         *service.AssetService
	AlertService         *service.AlertService

	MCPServer  *mcptransport.Server
	GRPCServer *grpc.Server
	HTTPServer *http.Server
	HealthSrv  *health.Server

	GRPCAddr string
	HTTPAddr string

	grpcListener net.Listener
	httpListener net.Listener
	grpcConn     *grpc.ClientConn

	disableCollectors bool
	bgCancel          context.CancelFunc
	bgWG              sync.WaitGroup
	closeOnce         sync.Once
}

// NewApp connects to PostgreSQL, runs auto-migrations, seeds built-in Sources, bootstraps
// the initial Admin account if needed, and wires all v2 services, gRPC handlers, gRPC-Gateway,
// native Go MCP server, and Collector Scheduler.
func NewApp(ctx context.Context, opts AppOptions) (*App, error) {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Load()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dbWrapper, err := storage.ConnectFromConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}

	cleanupOnErr := func() {
		_ = dbWrapper.Close()
	}

	if cfg.AutoMigrate {
		applied, err := storage.MigrateUp(ctx, dbWrapper.DB)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("run v2 migrations: %w", err)
		}
		if len(applied) > 0 {
			logger.Info("applied embedded v2 SQL migrations", "migrations", applied)
		}
	}

	if err := storage.SeedDefaultSources(ctx, dbWrapper.DB); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("seed default sources: %w", err)
	}

	repos := storage.NewRepositories(dbWrapper.DB)

	bootRes, err := auth.BootstrapDefaultAdmin(
		ctx,
		repos.Users,
		repos.Teams,
		cfg.DefaultAdminUsername,
		cfg.DefaultAdminPassword,
		"",
	)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("bootstrap default admin: %w", err)
	}
	if bootRes.Created {
		logger.Info("bootstrapped default admin user and default team",
			"username", bootRes.Admin.Username,
			"team", bootRes.Team.Slug)
	}

	jwtMgr, err := auth.NewJWTManager(cfg.JWTConfig.Secret, cfg.JWTConfig.Expiry)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init jwt manager: %w", err)
	}

	authProvider := auth.NewLocalAuthProvider(repos.Users)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)
	auditLogger := auth.NewAuditLogger(repos.AuditLogs)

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

	channelRegistry := channels.NewRegistry(nil)
	alertEngine := notify.NewEngine(notify.EngineDeps{
		Alerts:          repos.Alerts,
		Teams:           repos.Teams,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		Assets:          repos.Assets,
		Registry:        channelRegistry,
		Logger:          logger,
	})
	alertEngine.RegisterEventHandlers(eventBus)
	matcher.SetOnExposuresDetected(alertEngine.ProcessExposures)
	digestScheduler := notify.NewDigestScheduler(alertEngine)

	registry, err := buildCollectorRegistry(cfg, logger)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("build collector registry: %w", err)
	}

	scheduler := collector.NewScheduler(collector.SchedulerDeps{
		Registry:            registry,
		Sources:             repos.Sources,
		Runs:                repos.CollectorRuns,
		Pipeline:            pipeline,
		Logger:              logger,
		DefaultBackfillDays: cfg.Collector.BackfillDays,
	})

	authSvc := service.NewAuthService(
		authProvider,
		jwtMgr,
		tokenMgr,
		repos.Users,
		repos.Teams,
		repos.APITokens,
		repos.AuditLogs,
	)
	teamSvc := service.NewTeamService(repos.Teams, repos.Users, repos.AuditLogs)
	sourceSvc := service.NewSourceService(repos.Sources, repos.CollectorRuns, scheduler, repos.AuditLogs)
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
	alertSvc := service.NewAlertService(service.AlertServiceDeps{
		Alerts:    repos.Alerts,
		Teams:     repos.Teams,
		AuditLogs: repos.AuditLogs,
		Engine:    alertEngine,
		Scheduler: digestScheduler,
	})

	mcpSrv := mcptransport.NewServer(mcptransport.ServerDeps{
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

	grpcListener, err := net.Listen("tcp", cfg.GRPCPort)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("listen gRPC %s: %w", cfg.GRPCPort, err)
	}

	httpListener, err := net.Listen("tcp", cfg.HTTPPort)
	if err != nil {
		_ = grpcListener.Close()
		cleanupOnErr()
		return nil, fmt.Errorf("listen HTTP %s: %w", cfg.HTTPPort, err)
	}

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(authenticator.UnaryServerInterceptor()),
	)
	healthSrv := health.NewServer()
	grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)

	secrav2.RegisterAuthServiceServer(grpcSrv, grpctransport.NewAuthHandler(authSvc))
	secrav2.RegisterTeamServiceServer(grpcSrv, grpctransport.NewTeamHandler(teamSvc))
	secrav2.RegisterSourceServiceServer(grpcSrv, grpctransport.NewSourceHandler(sourceSvc))
	secrav2.RegisterAdvisoryServiceServer(grpcSrv, grpctransport.NewAdvisoryHandler(advisorySvc, actorFromContext))
	secrav2.RegisterVulnerabilityServiceServer(grpcSrv, grpctransport.NewVulnerabilityHandler(vulnSvc, actorFromContext))
	secrav2.RegisterAssetServiceServer(grpcSrv, grpctransport.NewAssetHandler(assetSvc))

	alertSrv := opts.AlertServiceServer
	if alertSrv == nil {
		alertSrv = grpctransport.NewAlertHandler(alertSvc)
	}
	if opts.RegisterExtraGRPC == nil || opts.AlertServiceServer != nil {
		secrav2.RegisterAlertServiceServer(grpcSrv, alertSrv)
	}

	// Establish a single loopback gRPC client connection for gRPC-Gateway so REST /api/v2/*
	// executes the exact same gRPC UnaryServerInterceptor authentication path as native gRPC.
	grpcTCPAddr, ok := grpcListener.Addr().(*net.TCPAddr)
	if !ok {
		_ = httpListener.Close()
		_ = grpcListener.Close()
		cleanupOnErr()
		return nil, errors.New("unexpected non-TCP gRPC listener address")
	}
	loopbackTarget := fmt.Sprintf("127.0.0.1:%d", grpcTCPAddr.Port)
	grpcConn, err := grpc.NewClient(
		loopbackTarget,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		_ = httpListener.Close()
		_ = grpcListener.Close()
		cleanupOnErr()
		return nil, fmt.Errorf("create loopback gRPC client to %s: %w", loopbackTarget, err)
	}

	gwMux := runtime.NewServeMux(
		runtime.WithMarshalerOption(runtime.MIMEWildcard, &runtime.JSONPb{
			MarshalOptions: protojson.MarshalOptions{
				UseProtoNames:   false,
				EmitUnpopulated: false,
			},
			UnmarshalOptions: protojson.UnmarshalOptions{
				DiscardUnknown: true,
			},
		}),
	)

	gwRegistrations := []func(context.Context, *runtime.ServeMux, *grpc.ClientConn) error{
		secrav2.RegisterAuthServiceHandler,
		secrav2.RegisterTeamServiceHandler,
		secrav2.RegisterSourceServiceHandler,
		secrav2.RegisterAdvisoryServiceHandler,
		secrav2.RegisterVulnerabilityServiceHandler,
		secrav2.RegisterAssetServiceHandler,
	}
	if opts.RegisterExtraGRPC == nil || opts.AlertServiceServer != nil {
		gwRegistrations = append(gwRegistrations, secrav2.RegisterAlertServiceHandler)
	}

	for _, regFn := range gwRegistrations {
		if err := regFn(ctx, gwMux, grpcConn); err != nil {
			_ = grpcConn.Close()
			_ = httpListener.Close()
			_ = grpcListener.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("register gRPC-Gateway handler: %w", err)
		}
	}

	app := &App{
		Config:               cfg,
		Logger:               logger,
		DB:                   dbWrapper,
		Repos:                repos,
		EventBus:             eventBus,
		AuthProvider:         authProvider,
		JWTManager:           jwtMgr,
		TokenManager:         tokenMgr,
		Authenticator:        authenticator,
		AuditLogger:          auditLogger,
		SearchProvider:       searchProvider,
		DossierService:       dossierSvc,
		Pipeline:             pipeline,
		Matcher:              matcher,
		AlertEngine:          alertEngine,
		DigestScheduler:      digestScheduler,
		CollectorRegistry:    registry,
		Scheduler:            scheduler,
		AuthService:          authSvc,
		TeamService:          teamSvc,
		SourceService:        sourceSvc,
		AdvisoryService:      advisorySvc,
		VulnerabilityService: vulnSvc,
		AssetService:         assetSvc,
		AlertService:         alertSvc,
		MCPServer:            mcpSrv,
		GRPCServer:           grpcSrv,
		HealthSrv:            healthSrv,
		GRPCAddr:             grpcListener.Addr().String(),
		HTTPAddr:             httpListener.Addr().String(),
		grpcListener:         grpcListener,
		httpListener:         httpListener,
		grpcConn:             grpcConn,
		disableCollectors:    opts.DisableCollectors,
	}

	if opts.RegisterExtraGRPC != nil {
		if err := opts.RegisterExtraGRPC(ctx, grpcSrv, gwMux, grpcConn, app); err != nil {
			_ = grpcConn.Close()
			_ = httpListener.Close()
			_ = grpcListener.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("register extra gRPC/Gateway handlers: %w", err)
		}
	}

	httpMux := http.NewServeMux()
	httpMux.HandleFunc("/healthz", app.handleHealthz)
	httpMux.HandleFunc("/readyz", app.handleReadyz)
	mcpHandler := mcpSrv.HTTPHandler()
	httpMux.Handle("/mcp", mcpHandler)
	httpMux.Handle("/mcp/", mcpHandler)
	httpMux.Handle("/", gwMux)

	var rootHandler http.Handler = httpMux
	if len(cfg.CORSAllowedOrigins) > 0 {
		rootHandler = corsMiddleware(cfg.CORSAllowedOrigins, httpMux)
	}

	app.HTTPServer = &http.Server{
		Addr:              app.HTTPAddr,
		Handler:           rootHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	return app, nil
}

// Start launches the gRPC server, unified HTTP server (/api/v2/*, /mcp, /healthz, /readyz),
// and optional Collector Scheduler + background cold-start backfill.
func (a *App) Start(ctx context.Context) error {
	bgCtx, bgCancel := context.WithCancel(ctx)
	a.bgCancel = bgCancel

	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		a.Logger.Info("SECRA v2 gRPC server listening", "version", config.Version, "addr", a.GRPCAddr)
		if err := a.GRPCServer.Serve(a.grpcListener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			a.Logger.Error("gRPC server exited with error", "error", err)
		}
	}()

	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		a.Logger.Info("SECRA v2 HTTP server listening (REST /api/v2, MCP /mcp, healthz/readyz)",
			"version", config.Version, "addr", a.HTTPAddr)
		if err := a.HTTPServer.Serve(a.httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Logger.Error("HTTP server exited with error", "error", err)
		}
	}()

	if a.DigestScheduler != nil {
		if err := a.DigestScheduler.Start(bgCtx); err != nil {
			a.Logger.Error("failed to start alert digest scheduler", "error", err)
		}
	}

	if a.Config.Collector.Enabled && !a.disableCollectors {
		if err := a.Scheduler.Start(bgCtx); err != nil {
			a.Logger.Error("failed to start collector scheduler", "error", err)
		} else {
			a.bgWG.Add(1)
			go func() {
				defer a.bgWG.Done()
				a.Logger.Info("starting background cold-start collector backfill",
					"backfill_days", a.Config.Collector.BackfillDays)
				runs := a.Scheduler.StartupBackfill(bgCtx, a.Config.Collector.BackfillDays)
				a.Logger.Info("background cold-start collector backfill finished", "runs", len(runs))
			}()
		}
	}

	return nil
}

// Shutdown gracefully stops the Collector Scheduler, drains HTTP & gRPC servers, and closes PostgreSQL.
func (a *App) Shutdown(ctx context.Context) error {
	var shutdownErr error
	a.closeOnce.Do(func() {
		if a.HealthSrv != nil {
			a.HealthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_NOT_SERVING)
		}
		if a.bgCancel != nil {
			a.bgCancel()
		}
		if a.DigestScheduler != nil {
			a.DigestScheduler.Stop()
		}
		if a.Scheduler != nil {
			a.Scheduler.Stop()
		}
		if a.HTTPServer != nil {
			if err := a.HTTPServer.Shutdown(ctx); err != nil {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("shutdown HTTP server: %w", err))
			}
		}
		if a.grpcConn != nil {
			if err := a.grpcConn.Close(); err != nil {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("close loopback gRPC client: %w", err))
			}
		}
		if a.GRPCServer != nil {
			done := make(chan struct{})
			go func() {
				a.GRPCServer.GracefulStop()
				close(done)
			}()
			select {
			case <-done:
			case <-ctx.Done():
				a.GRPCServer.Stop()
			}
		}
		a.bgWG.Wait()
		if a.DB != nil {
			if err := a.DB.Close(); err != nil {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("close database: %w", err))
			}
		}
	})
	return shutdownErr
}

func (a *App) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": config.Version,
	})
}

func (a *App) handleReadyz(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if a.DB == nil || a.DB.DB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "not_ready",
			"database": "uninitialized",
		})
		return
	}

	if err := a.DB.DB.PingContext(pingCtx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "not_ready",
			"database": "unreachable",
			"error":    err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ready",
		"database": "ok",
		"version":  config.Version,
	})
}

func buildCollectorRegistry(cfg *config.AppConfig, logger *slog.Logger) (*collector.Registry, error) {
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
			return nil, fmt.Errorf("register collector %q: %w", col.Slug(), err)
		}
	}

	if err := registry.RegisterFactory(generic.ProtocolCSAF20, generic.NewCSAFFactory(httpClient)); err != nil {
		return nil, fmt.Errorf("register csaf_2_0 factory: %w", err)
	}
	if err := registry.RegisterFactory(generic.ProtocolRSS, generic.NewRSSFactory(httpClient)); err != nil {
		return nil, fmt.Errorf("register rss factory: %w", err)
	}
	if err := registry.RegisterFactory(generic.ProtocolAtom, generic.NewRSSFactory(httpClient)); err != nil {
		return nil, fmt.Errorf("register atom factory: %w", err)
	}

	return registry, nil
}

func actorFromContext(ctx context.Context) service.Actor {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p == nil {
		return service.Actor{}
	}
	return mcptransport.ActorFromPrincipal(p)
}

func corsMiddleware(allowedOrigins []string, next http.Handler) http.Handler {
	allowAll := slices.Contains(allowedOrigins, "*")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if allowAll {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else if slices.Contains(allowedOrigins, origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version")
			w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}
