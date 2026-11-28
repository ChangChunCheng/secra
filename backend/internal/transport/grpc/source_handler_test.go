package grpctransport_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	transportgrpc "github.com/ChangChunCheng/secra/internal/transport/grpc"
)

type grpcMockCollector struct {
	slug string
}

func (c *grpcMockCollector) Slug() string { return c.slug }
func (c *grpcMockCollector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{Slug: c.slug, Name: "Mock " + c.slug}
}
func (c *grpcMockCollector) Fetch(_ context.Context, _ collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	score := 8.6
	return []collector.NormalizedAdvisory{
		{
			ExternalID:  c.slug + "-ADV-1",
			Region:      "US",
			Title:       "Mock Collector Advisory",
			Summary:     "Triggered via SourceService.TriggerCollector gRPC",
			Severity:    "HIGH",
			CVSSScore:   &score,
			CVEIDs:      []string{"CVE-2026-7777"},
			PublishedAt: time.Now().UTC(),
		},
	}, map[string]any{"lastID": c.slug + "-ADV-1"}, nil
}

func TestSourceHandlerGRPCIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_source_grpc_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err)
	defer func() { _ = pgContainer.Terminate(context.Background()) }()

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err)
	defer func() { _ = wrapper.Close() }()

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err)
	require.NoError(t, storage.SeedDefaultSources(ctx, wrapper.DB))

	repos := storage.NewRepositories(wrapper.DB)
	boot, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "super-secret-admin", "admin@secra.local")
	require.NoError(t, err)

	analystHash, err := auth.HashPassword("analyst-secret")
	require.NoError(t, err)
	analystUser := &domain.User{
		Username:     "analyst1",
		Email:        "analyst1@secra.local",
		PasswordHash: analystHash,
		OrgRole:      domain.OrgRoleAnalyst,
		AuthProvider: auth.AuthProviderLocal,
	}
	require.NoError(t, repos.Users.Create(ctx, analystUser))

	memberHash, err := auth.HashPassword("member-secret")
	require.NoError(t, err)
	memberUser := &domain.User{
		Username:     "member1",
		Email:        "member1@secra.local",
		PasswordHash: memberHash,
		OrgRole:      domain.OrgRoleMember,
		AuthProvider: auth.AuthProviderLocal,
	}
	require.NoError(t, repos.Users.Create(ctx, memberUser))

	jwtMgr, err := auth.NewJWTManager("source-grpc-secret", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)

	adminJWT, _, err := jwtMgr.Issue(boot.Admin)
	require.NoError(t, err)
	analystJWT, _, err := jwtMgr.Issue(analystUser)
	require.NoError(t, err)
	memberJWT, _, err := jwtMgr.Issue(memberUser)
	require.NoError(t, err)

	reg := collector.NewRegistry()
	reg.MustRegister(&grpcMockCollector{slug: "nvd"})
	require.NoError(t, reg.RegisterFactory("csaf_2_0", func(src *domain.Source) (collector.Collector, error) {
		return &grpcMockCollector{slug: src.Slug}, nil
	}))

	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})
	sched := collector.NewScheduler(collector.SchedulerDeps{
		Registry: reg,
		Sources:  repos.Sources,
		Runs:     repos.CollectorRuns,
		Pipeline: pipeline,
	})

	sourceSvc := service.NewSourceService(repos.Sources, repos.CollectorRuns, sched, repos.AuditLogs)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	srv := googlegrpc.NewServer(
		googlegrpc.UnaryInterceptor(authenticator.UnaryServerInterceptor()),
	)
	secrav2.RegisterSourceServiceServer(srv, transportgrpc.NewSourceHandler(sourceSvc))

	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	client := secrav2.NewSourceServiceClient(conn)

	withBearer := func(tok string) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+tok))
	}
	adminCtx := withBearer(adminJWT)
	analystCtx := withBearer(analystJWT)
	memberCtx := withBearer(memberJWT)

	// 1. ListSources returns seeded built-in sources.
	listResp, err := client.ListSources(memberCtx, &secrav2.ListSourcesRequest{})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(listResp.GetSources()), 11)

	// 2. GetSource by slug.
	getResp, err := client.GetSource(memberCtx, &secrav2.GetSourceRequest{Id: "nvd"})
	require.NoError(t, err)
	assert.Equal(t, "nvd", getResp.GetSource().GetSlug())
	assert.True(t, getResp.GetSource().GetBuiltIn())

	// 3. CreateSource RBAC: analyst/member denied, admin creates custom CSAF 2.0 source.
	csafCfg, err := structpb.NewStruct(map[string]any{
		"provider_metadata_url": "https://vendor.example/.well-known/csaf/provider-metadata.json",
		"schedule_cron":         "0 */20 * * * *",
	})
	require.NoError(t, err)

	_, err = client.CreateSource(analystCtx, &secrav2.CreateSourceRequest{
		Slug:     "custom-csaf",
		Name:     "Custom Vendor CSAF",
		Protocol: "csaf_2_0",
		Config:   csafCfg,
		Enabled:  true,
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	createResp, err := client.CreateSource(adminCtx, &secrav2.CreateSourceRequest{
		Slug:     "custom-csaf",
		Name:     "Custom Vendor CSAF",
		Protocol: "csaf_2_0",
		Region:   "EU",
		Config:   csafCfg,
		Enabled:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, "custom-csaf", createResp.GetSource().GetSlug())
	assert.Equal(t, secrav2.TrustTier_TRUST_TIER_TRUSTED, createResp.GetSource().GetTrustTier())
	assert.False(t, createResp.GetSource().GetBuiltIn())

	// 4. UpdateSource by Admin.
	newName := "Updated Custom Vendor CSAF"
	newPriority := int32(14)
	updResp, err := client.UpdateSource(adminCtx, &secrav2.UpdateSourceRequest{
		Id:           "custom-csaf",
		Name:         &newName,
		PriorityRank: &newPriority,
	})
	require.NoError(t, err)
	assert.Equal(t, newName, updResp.GetSource().GetName())
	assert.Equal(t, int32(14), updResp.GetSource().GetPriorityRank())

	// 5. TriggerCollector: Member denied; Analyst triggers custom-csaf via dynamic factory!
	_, err = client.TriggerCollector(memberCtx, &secrav2.TriggerCollectorRequest{Id: "custom-csaf"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	trigResp, err := client.TriggerCollector(analystCtx, &secrav2.TriggerCollectorRequest{
		Id:         "custom-csaf",
		IsBackfill: true,
	})
	require.NoError(t, err)
	require.NotNil(t, trigResp.GetRun())
	assert.Equal(t, secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_SUCCEEDED, trigResp.GetRun().GetStatus())
	assert.Equal(t, int32(1), trigResp.GetRun().GetItemsFetched())
	assert.Equal(t, int32(1), trigResp.GetRun().GetItemsUpserted())
	assert.True(t, trigResp.GetRun().GetIsBackfill())

	// 6. ListCollectorRuns returns the persisted run filtered by source slug & status.
	runsResp, err := client.ListCollectorRuns(memberCtx, &secrav2.ListCollectorRunsRequest{
		SourceId: "custom-csaf",
		Status:   secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_SUCCEEDED,
	})
	require.NoError(t, err)
	require.Len(t, runsResp.GetRuns(), 1)
	assert.Equal(t, "custom-csaf", runsResp.GetRuns()[0].GetSourceSlug())

	// 7. DeleteSource:
	// - Built-in source rejected with PermissionDenied.
	_, err = client.DeleteSource(adminCtx, &secrav2.DeleteSourceRequest{Id: "nvd"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// - Custom source with existing ingested advisories returns AlreadyExists (ErrConflict) to prevent orphaning.
	_, err = client.DeleteSource(adminCtx, &secrav2.DeleteSourceRequest{Id: "custom-csaf"})
	assert.Equal(t, codes.AlreadyExists, status.Code(err))

	// - Custom source without advisories deletes cleanly.
	rssCfg, err := structpb.NewStruct(map[string]any{
		"feed_url": "https://vendor.example/advisories.rss",
	})
	require.NoError(t, err)
	_, err = client.CreateSource(adminCtx, &secrav2.CreateSourceRequest{
		Slug:     "custom-rss-ephemeral",
		Name:     "Ephemeral RSS",
		Protocol: "rss",
		Config:   rssCfg,
		Enabled:  false,
	})
	require.NoError(t, err)

	delResp, err := client.DeleteSource(adminCtx, &secrav2.DeleteSourceRequest{Id: "custom-rss-ephemeral"})
	require.NoError(t, err)
	assert.True(t, delResp.GetDeleted())

	_, err = client.GetSource(adminCtx, &secrav2.GetSourceRequest{Id: "custom-rss-ephemeral"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}
