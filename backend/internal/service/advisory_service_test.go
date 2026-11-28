package service_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func setupServiceTestDB(t *testing.T) (*storage.Repositories, *domain.InMemoryEventBus, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_service_test"),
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
	bus := domain.NewInMemoryEventBus()

	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return repos, bus, cleanup
}

type svcEventRecorder struct {
	mu       sync.Mutex
	advEvts  []domain.AdvisoryPublishedEvent
	vulnEvts []domain.VulnerabilityUpdatedEvent
}

func newSvcEventRecorder(bus *domain.InMemoryEventBus) *svcEventRecorder {
	rec := &svcEventRecorder{}
	bus.Subscribe(domain.EventAdvisoryPublished, func(_ context.Context, e domain.DomainEvent) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.advEvts = append(rec.advEvts, e.(domain.AdvisoryPublishedEvent))
		return nil
	})
	bus.Subscribe(domain.EventVulnerabilityUpdated, func(_ context.Context, e domain.DomainEvent) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.vulnEvts = append(rec.vulnEvts, e.(domain.VulnerabilityUpdatedEvent))
		return nil
	})
	return rec
}

func (r *svcEventRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advEvts = nil
	r.vulnEvts = nil
}

func ptrF64(v float64) *float64 { return &v }
func ptrBool(v bool) *bool      { return &v }

func TestResolveSubmissionTrust(t *testing.T) {
	uid := uuid.New()
	tokID := uuid.New()

	cases := []struct {
		name       string
		actor      service.Actor
		wantTier   domain.TrustTier
		wantStatus domain.ReviewStatus
		wantSlug   string
		wantSubBy  domain.SubmittedByType
		wantErr    error
	}{
		{
			name:    "Unauthenticated",
			actor:   service.Actor{},
			wantErr: domain.ErrUnauthorized,
		},
		{
			name:       "AdminUserPublishesImmediately",
			actor:      service.Actor{UserID: uid, Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAdmin},
			wantTier:   domain.TrustTierTrusted,
			wantStatus: domain.ReviewStatusPublished,
			wantSlug:   "manual",
			wantSubBy:  domain.SubmittedByUser,
		},
		{
			name:       "AnalystUserPublishesImmediately",
			actor:      service.Actor{UserID: uid, Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAnalyst},
			wantTier:   domain.TrustTierTrusted,
			wantStatus: domain.ReviewStatusPublished,
			wantSlug:   "manual",
			wantSubBy:  domain.SubmittedByUser,
		},
		{
			name:       "MemberUserEntersReviewQueue",
			actor:      service.Actor{UserID: uid, Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleMember},
			wantTier:   domain.TrustTierReviewRequired,
			wantStatus: domain.ReviewStatusPendingReview,
			wantSlug:   "manual",
			wantSubBy:  domain.SubmittedByUser,
		},
		{
			name: "AgentWithIngestPublishPublishesImmediately",
			actor: service.Actor{
				UserID:  uid,
				Type:    domain.ActorTypeAgent,
				TokenID: &tokID,
				IsToken: true,
				Scopes:  []string{domain.ScopeIngestPublish},
			},
			wantTier:   domain.TrustTierTrusted,
			wantStatus: domain.ReviewStatusPublished,
			wantSlug:   "agent",
			wantSubBy:  domain.SubmittedByAgent,
		},
		{
			name: "AgentWithIngestSubmitEntersReviewQueueEvenIfOwnerIsAdmin",
			actor: service.Actor{
				UserID:  uid,
				Type:    domain.ActorTypeAgent,
				OrgRole: domain.OrgRoleAdmin,
				TokenID: &tokID,
				IsToken: true,
				Scopes:  []string{domain.ScopeIngestSubmit},
			},
			wantTier:   domain.TrustTierReviewRequired,
			wantStatus: domain.ReviewStatusPendingReview,
			wantSlug:   "agent",
			wantSubBy:  domain.SubmittedByAgent,
		},
		{
			name: "AgentWithReadOnlyScopeForbidden",
			actor: service.Actor{
				UserID:  uid,
				Type:    domain.ActorTypeAgent,
				TokenID: &tokID,
				IsToken: true,
				Scopes:  []string{domain.ScopeIntelRead},
			},
			wantErr: domain.ErrForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tier, status, slug, subBy, err := service.ResolveSubmissionTrust(tc.actor)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantTier, tier)
			assert.Equal(t, tc.wantStatus, status)
			assert.Equal(t, tc.wantSlug, slug)
			assert.Equal(t, tc.wantSubBy, subBy)
		})
	}
}

func TestAdvisoryService_TrustTierRoutingAndReviewQueueIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, bus, cleanup := setupServiceTestDB(t)
	defer cleanup()

	rec := newSvcEventRecorder(bus)
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})
	advSvc := service.NewAdvisoryService(pipeline, repos.Advisories, repos.AuditLogs)

	// Seed users so foreign key reviewed_by_id / submitted_by_id joins work cleanly.
	adminUser := &domain.User{Username: "admin", Email: "admin@secra.local", OrgRole: domain.OrgRoleAdmin}
	analystUser := &domain.User{Username: "analyst", Email: "analyst@secra.local", OrgRole: domain.OrgRoleAnalyst}
	memberUser := &domain.User{Username: "member", Email: "member@secra.local", OrgRole: domain.OrgRoleMember}
	require.NoError(t, repos.Users.Create(ctx, adminUser))
	require.NoError(t, repos.Users.Create(ctx, analystUser))
	require.NoError(t, repos.Users.Create(ctx, memberUser))

	adminActor := service.Actor{UserID: adminUser.ID, Username: "admin", Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAdmin}
	analystActor := service.Actor{UserID: analystUser.ID, Username: "analyst", Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAnalyst}
	memberActor := service.Actor{UserID: memberUser.ID, Username: "member", Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleMember}
	agentSubmitActor := service.Actor{
		UserID:   memberUser.ID,
		Username: "member",
		Type:     domain.ActorTypeAgent,
		IsToken:  true,
		Scopes:   []string{domain.ScopeIngestSubmit},
	}
	agentPublishActor := service.Actor{
		UserID:   analystUser.ID,
		Username: "analyst",
		Type:     domain.ActorTypeAgent,
		IsToken:  true,
		Scopes:   []string{domain.ScopeIngestPublish},
	}

	// 1. Member submits advisory -> pending_review; must NOT pollute canonical scores or emit events.
	rec.reset()
	memberAdv, err := advSvc.SubmitAdvisory(ctx, memberActor, service.SubmitAdvisoryInput{
		Title:           "Community Report: Critical OpenSSL RCE",
		Summary:         "Submitted by member for analyst verification.",
		ContentMarkdown: "Full PoC details.",
		Region:          "TW",
		CVEIDs:          []string{"CVE-2026-7777"},
		Severity:        domain.SeverityCritical,
		CVSSScore:       ptrF64(9.9),
		AffectedPackages: []ingest.AffectedPackageInput{
			{VendorNorm: "openssl", ProductNorm: "openssl", VersionEnd: "3.2.1", VersionScheme: domain.VersionSchemeSemver},
		},
		References: []ingest.ReferenceInput{
			{URL: "https://example.com/openssl-report", Label: "Community"},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, domain.ReviewStatusPendingReview, memberAdv.ReviewStatus)
	assert.Equal(t, domain.TrustTierReviewRequired, memberAdv.TrustTier)
	assert.Equal(t, "manual", memberAdv.SourceSlug)
	assert.Equal(t, []string{"CVE-2026-7777"}, memberAdv.CVEIDs)
	assert.Empty(t, rec.advEvts, "pending_review submission must not emit AdvisoryPublishedEvent")
	assert.Empty(t, rec.vulnEvts, "pending_review submission must not emit VulnerabilityUpdatedEvent")

	// Vulnerability stub must NOT exist yet.
	_, err = repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-7777")
	assert.ErrorIs(t, err, domain.ErrNotFound)

	// 2. Agent with ingest:submit -> pending_review on source 'agent'.
	agentPendingAdv, err := advSvc.SubmitAdvisory(ctx, agentSubmitActor, service.SubmitAdvisoryInput{
		Title:    "Agent Unverified Alert",
		Summary:  "Awaiting human review.",
		Region:   "US",
		CVEIDs:   []string{"CVE-2026-7778"},
		Severity: domain.SeverityHigh,
		CVSSScore: ptrF64(8.5),
	})
	require.NoError(t, err)
	assert.Equal(t, domain.ReviewStatusPendingReview, agentPendingAdv.ReviewStatus)
	assert.Equal(t, "agent", agentPendingAdv.SourceSlug)
	assert.Empty(t, rec.advEvts)

	// 3. ListReviewQueue shows both pending advisories with their proposed CVE IDs.
	queue, page, err := advSvc.ListReviewQueue(ctx, "", "", domain.PageRequest{Page: 1, PageSize: 20})
	require.NoError(t, err)
	assert.Equal(t, int64(2), page.TotalCount)
	assert.Len(t, queue, 2)

	// 4. Member attempting ReviewAdvisory -> ErrForbidden.
	_, err = advSvc.ReviewAdvisory(ctx, memberActor, memberAdv.ID, true, "self-approve")
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 5. Analyst approves memberAdv -> transitions to published, links CVE, recomputes Canonical Score, emits events!
	rec.reset()
	approved, err := advSvc.ReviewAdvisory(ctx, analystActor, memberAdv.ID, true, "Verified with vendor bulletin")
	require.NoError(t, err)
	assert.Equal(t, domain.ReviewStatusPublished, approved.ReviewStatus)
	require.NotNil(t, approved.ReviewedByID)
	assert.Equal(t, analystUser.ID, *approved.ReviewedByID)
	assert.Equal(t, "Verified with vendor bulletin", approved.ReviewNote)
	assert.Equal(t, []string{"CVE-2026-7777"}, approved.CVEIDs)
	require.Len(t, approved.Affected, 1)
	require.NotNil(t, approved.Affected[0].VulnerabilityID)

	v7777, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-7777")
	require.NoError(t, err)
	assert.Equal(t, domain.SeverityCritical, v7777.CanonicalSeverity)
	require.NotNil(t, v7777.CanonicalCVSSScore)
	assert.InDelta(t, 9.9, *v7777.CanonicalCVSSScore, 0.001)
	assert.Equal(t, "manual", v7777.CanonicalScoreSourceSlug)

	require.Len(t, rec.advEvts, 1)
	assert.Equal(t, approved.ID, rec.advEvts[0].AdvisoryID)
	require.Len(t, rec.vulnEvts, 1)
	assert.Equal(t, "CVE-2026-7777", rec.vulnEvts[0].CVEID)

	// 6. Admin rejects agentPendingAdv -> rejected, no CVE stub created, no events emitted.
	rec.reset()
	rejected, err := advSvc.ReviewAdvisory(ctx, adminActor, agentPendingAdv.ID, false, "False positive duplicate")
	require.NoError(t, err)
	assert.Equal(t, domain.ReviewStatusRejected, rejected.ReviewStatus)
	assert.Equal(t, "False positive duplicate", rejected.ReviewNote)
	assert.Empty(t, rec.advEvts)
	assert.Empty(t, rec.vulnEvts)

	_, err = repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-7778")
	assert.ErrorIs(t, err, domain.ErrNotFound)

	// Re-reviewing an already rejected advisory returns ErrConflict.
	_, err = advSvc.ReviewAdvisory(ctx, adminActor, agentPendingAdv.ID, true, "retry")
	assert.ErrorIs(t, err, domain.ErrConflict)

	// 7. Trusted Agent (ingest:publish) and Analyst publish immediately without Review Queue.
	rec.reset()
	trustedAgentAdv, err := advSvc.SubmitAdvisory(ctx, agentPublishActor, service.SubmitAdvisoryInput{
		Title:    "Trusted SOC Agent Pre-CVE Alert",
		Summary:  "Zero-day observed in honeypot telemetry.",
		Region:   "GLOBAL",
		Severity: domain.SeverityHigh,
	})
	require.NoError(t, err)
	assert.Equal(t, domain.ReviewStatusPublished, trustedAgentAdv.ReviewStatus)
	assert.Equal(t, domain.TrustTierTrusted, trustedAgentAdv.TrustTier)
	assert.Equal(t, "agent", trustedAgentAdv.SourceSlug)
	require.Len(t, rec.advEvts, 1)
	assert.True(t, rec.advEvts[0].IsPreCVE)

	// Verify ListAdvisories HasCVE=false returns the Pre-CVE Advisory.
	preCVEs, prePage, err := advSvc.ListAdvisories(ctx, domain.AdvisoryFilter{
		HasCVE:       ptrBool(false),
		ReviewStatus: domain.ReviewStatusPublished,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), prePage.TotalCount)
	assert.Equal(t, trustedAgentAdv.ID, preCVEs[0].ID)

	// Verify GetAdvisory hydrates AffectedPackages & References.
	fetched, err := advSvc.GetAdvisory(ctx, memberAdv.ID)
	require.NoError(t, err)
	assert.Len(t, fetched.Affected, 1)
	assert.Len(t, fetched.References, 1)
}
