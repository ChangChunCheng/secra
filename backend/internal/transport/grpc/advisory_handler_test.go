package grpctransport_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	grpctransport "github.com/ChangChunCheng/secra/internal/transport/grpc"
)

type actorCtxKey struct{}

func withActor(ctx context.Context, actor service.Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, actor)
}

func actorFromCtx(ctx context.Context) service.Actor {
	if a, ok := ctx.Value(actorCtxKey{}).(service.Actor); ok {
		return a
	}
	return service.Actor{}
}

func setupGRPCTestDB(t *testing.T) (*storage.Repositories, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_grpc_intel_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err)

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err)

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err)
	require.NoError(t, storage.SeedDefaultSources(ctx, wrapper.DB))

	repos := storage.NewRepositories(wrapper.DB)
	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return repos, cleanup
}

func TestAdvisoryAndVulnerabilityGRPCHandlersIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, cleanup := setupGRPCTestDB(t)
	defer cleanup()

	bus := domain.NewInMemoryEventBus()
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})
	advSvc := service.NewAdvisoryService(pipeline, repos.Advisories, repos.AuditLogs)
	vulnSvc := service.NewVulnerabilityService(service.VulnerabilityServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		CollectorRuns:   repos.CollectorRuns,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
		AuditLogs:       repos.AuditLogs,
	})

	advHandler := grpctransport.NewAdvisoryHandler(advSvc, actorFromCtx)
	vulnHandler := grpctransport.NewVulnerabilityHandler(vulnSvc, actorFromCtx)

	// Compile-time interface assertions.
	var _ secrav2.AdvisoryServiceServer = advHandler
	var _ secrav2.VulnerabilityServiceServer = vulnHandler

	analyst := &domain.User{Username: "grpc-analyst", Email: "analyst@grpc.local", OrgRole: domain.OrgRoleAnalyst}
	member := &domain.User{Username: "grpc-member", Email: "member@grpc.local", OrgRole: domain.OrgRoleMember}
	require.NoError(t, repos.Users.Create(ctx, analyst))
	require.NoError(t, repos.Users.Create(ctx, member))

	team := &domain.Team{Slug: "grpc-soc", Name: "gRPC SOC"}
	require.NoError(t, repos.Teams.Create(ctx, team))

	analystCtx := withActor(ctx, service.Actor{UserID: analyst.ID, Username: analyst.Username, Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAnalyst})
	memberCtx := withActor(ctx, service.Actor{UserID: member.ID, Username: member.Username, Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleMember})

	// Unauthenticated submit -> Unauthenticated status code.
	_, err := advHandler.SubmitAdvisory(ctx, &secrav2.SubmitAdvisoryRequest{Title: "No Auth"})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	// Invalid UUID on GetAdvisory -> InvalidArgument.
	_, err = advHandler.GetAdvisory(ctx, &secrav2.GetAdvisoryRequest{Id: "not-a-uuid"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	// Member submits advisory -> enters Review Queue.
	score := 9.2
	subResp, err := advHandler.SubmitAdvisory(memberCtx, &secrav2.SubmitAdvisoryRequest{
		Title:           "Member Zero-Day Advisory",
		Summary:         "Submitted via gRPC",
		ContentMarkdown: "Remediation steps.",
		Region:          "TW",
		CveIds:          []string{"CVE-2026-6001"},
		Severity:        secrav2.Severity_SEVERITY_CRITICAL,
		CvssScore:       &score,
		AffectedPackages: []*secrav2.AffectedPackage{
			{
				VendorNorm:    "acme",
				ProductNorm:   "vpn",
				VersionScheme: secrav2.VersionScheme_VERSION_SCHEME_SEMVER,
				VersionEnd:    "2.0.0",
			},
		},
		References: []*secrav2.AdvisoryReference{
			{Url: "https://example.com/advisory", Source: "Vendor", Tags: []string{"Patch"}},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, secrav2.ReviewStatus_REVIEW_STATUS_PENDING_REVIEW, subResp.GetAdvisory().GetReviewStatus())
	assert.Equal(t, secrav2.TrustTier_TRUST_TIER_REVIEW_REQUIRED, subResp.GetAdvisory().GetTrustTier())
	assert.Equal(t, []string{"CVE-2026-6001"}, subResp.GetAdvisory().GetCveIds())

	// ListReviewQueue returns 1 pending advisory.
	rqResp, err := advHandler.ListReviewQueue(analystCtx, &secrav2.ListReviewQueueRequest{
		Region: "TW",
		Page:   &secrav2.PageRequest{Page: 1, PageSize: 10},
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), rqResp.GetPage().GetTotalCount())
	require.Len(t, rqResp.GetAdvisories(), 1)

	// Member cannot review -> PermissionDenied.
	_, err = advHandler.ReviewAdvisory(memberCtx, &secrav2.ReviewAdvisoryRequest{
		Id:      subResp.GetAdvisory().GetId(),
		Approve: true,
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Analyst approves via gRPC -> published & creates canonical Vulnerability.
	revResp, err := advHandler.ReviewAdvisory(analystCtx, &secrav2.ReviewAdvisoryRequest{
		Id:      subResp.GetAdvisory().GetId(),
		Approve: true,
		Reason:  "Verified",
	})
	require.NoError(t, err)
	assert.Equal(t, secrav2.ReviewStatus_REVIEW_STATUS_PUBLISHED, revResp.GetAdvisory().GetReviewStatus())
	assert.Equal(t, "Verified", revResp.GetAdvisory().GetReviewReason())

	// GetAdvisory returns hydrated packages & references.
	getAdvResp, err := advHandler.GetAdvisory(analystCtx, &secrav2.GetAdvisoryRequest{
		Id: subResp.GetAdvisory().GetId(),
	})
	require.NoError(t, err)
	assert.Len(t, getAdvResp.GetAdvisory().GetAffectedPackages(), 1)
	assert.Len(t, getAdvResp.GetAdvisory().GetReferences(), 1)

	// Analyst submits a Pre-CVE Advisory directly -> published immediately.
	preResp, err := advHandler.SubmitAdvisory(analystCtx, &secrav2.SubmitAdvisoryRequest{
		Title:    "Analyst Pre-CVE Advisory",
		Region:   "JP",
		Severity: secrav2.Severity_SEVERITY_HIGH,
	})
	require.NoError(t, err)
	assert.Equal(t, secrav2.ReviewStatus_REVIEW_STATUS_PUBLISHED, preResp.GetAdvisory().GetReviewStatus())

	// ListAdvisories with has_cve=false returns Pre-CVE Advisory.
	hasCVEFalse := false
	listAdvResp, err := advHandler.ListAdvisories(analystCtx, &secrav2.ListAdvisoriesRequest{
		HasCve:       &hasCVEFalse,
		ReviewStatus: secrav2.ReviewStatus_REVIEW_STATUS_PUBLISHED,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), listAdvResp.GetPage().GetTotalCount())
	assert.Equal(t, preResp.GetAdvisory().GetId(), listAdvResp.GetAdvisories()[0].GetId())

	// VulnerabilityService gRPC RPCs: SearchVulnerabilities, GetVulnerability, UpdateTriageStatus,
	// AddTriageNote, ListTriageNotes, GetCVEDossier, GetDashboardStats.
	searchResp, err := vulnHandler.SearchVulnerabilities(analystCtx, &secrav2.SearchVulnerabilitiesRequest{
		Query:      "CVE-2026-6001",
		Severities: []secrav2.Severity{secrav2.Severity_SEVERITY_CRITICAL},
	})
	require.NoError(t, err)
	require.Len(t, searchResp.GetVulnerabilities(), 1)
	assert.Equal(t, "CVE-2026-6001", searchResp.GetVulnerabilities()[0].GetCveId())

	getVulnResp, err := vulnHandler.GetVulnerability(analystCtx, &secrav2.GetVulnerabilityRequest{
		CveId:  "CVE-2026-6001",
		TeamId: team.ID.String(),
	})
	require.NoError(t, err)
	assert.InDelta(t, 9.2, getVulnResp.GetVulnerability().GetCanonicalCvssScore(), 0.001)

	triageResp, err := vulnHandler.UpdateTriageStatus(analystCtx, &secrav2.UpdateTriageStatusRequest{
		TeamId:          team.ID.String(),
		VulnerabilityId: "CVE-2026-6001",
		Status:          secrav2.TriageStatus_TRIAGE_STATUS_MITIGATED,
		NoteMarkdown:    "Patched in production.",
	})
	require.NoError(t, err)
	assert.Equal(t, secrav2.TriageStatus_TRIAGE_STATUS_MITIGATED, triageResp.GetTriageRecord().GetStatus())
	assert.Equal(t, "Patched in production.", triageResp.GetTriageNote().GetBodyMarkdown())

	noteResp, err := vulnHandler.AddTriageNote(analystCtx, &secrav2.AddTriageNoteRequest{
		TeamId:          team.ID.String(),
		VulnerabilityId: "CVE-2026-6001",
		BodyMarkdown:    "Verified by rescan.",
	})
	require.NoError(t, err)
	assert.Equal(t, "Verified by rescan.", noteResp.GetTriageNote().GetBodyMarkdown())

	notesResp, err := vulnHandler.ListTriageNotes(analystCtx, &secrav2.ListTriageNotesRequest{
		TeamId:          team.ID.String(),
		VulnerabilityId: "CVE-2026-6001",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), notesResp.GetPage().GetTotalCount())

	dossierResp, err := vulnHandler.GetCVEDossier(analystCtx, &secrav2.GetCVEDossierRequest{
		CveId:  "CVE-2026-6001",
		TeamId: team.ID.String(),
	})
	require.NoError(t, err)
	assert.Equal(t, "CVE-2026-6001", dossierResp.GetDossier().GetVulnerability().GetCveId())
	assert.Len(t, dossierResp.GetDossier().GetScoreMatrix(), 1)
	assert.True(t, dossierResp.GetDossier().GetScoreMatrix()[0].GetIsCanonical())
	assert.Equal(t, secrav2.TriageStatus_TRIAGE_STATUS_MITIGATED, dossierResp.GetDossier().GetTriageRecord().GetStatus())
	assert.Len(t, dossierResp.GetDossier().GetTriageNotes(), 2)

	dashResp, err := vulnHandler.GetDashboardStats(analystCtx, &secrav2.GetDashboardStatsRequest{
		TeamId:      team.ID.String(),
		RecentLimit: 5,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), dashResp.GetStats().GetTotalVulnerabilities())
	assert.Equal(t, int64(1), dashResp.GetStats().GetCriticalCount())
	assert.Equal(t, int64(1), dashResp.GetStats().GetPreCveAdvisoryCount())
	assert.Len(t, dashResp.GetStats().GetRecentAdvisories(), 2)
	assert.Len(t, dashResp.GetStats().GetCollectorHealth(), 9)
}
