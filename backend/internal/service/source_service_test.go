package service_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

type memSourceRepo struct {
	mu      sync.Mutex
	sources map[uuid.UUID]*domain.Source
}

func newMemSourceRepo() *memSourceRepo {
	return &memSourceRepo{sources: make(map[uuid.UUID]*domain.Source)}
}

func (r *memSourceRepo) Create(_ context.Context, s *domain.Source) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.sources {
		if existing.Slug == s.Slug {
			return domain.ErrConflict
		}
	}
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	now := time.Now().UTC()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.UpdatedAt.IsZero() {
		s.UpdatedAt = now
	}
	cp := *s
	r.sources[s.ID] = &cp
	return nil
}

func (r *memSourceRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.Source, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sources[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *s
	return &cp, nil
}

func (r *memSourceRepo) GetBySlug(_ context.Context, slug string) (*domain.Source, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sources {
		if s.Slug == slug {
			cp := *s
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memSourceRepo) GetByIDOrSlug(ctx context.Context, idOrSlug string) (*domain.Source, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		return r.GetByID(ctx, id)
	}
	return r.GetBySlug(ctx, idOrSlug)
}

func (r *memSourceRepo) List(_ context.Context, filter domain.SourceFilter) ([]*domain.Source, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*domain.Source
	for _, s := range r.sources {
		if filter.Region != "" && s.Region != filter.Region {
			continue
		}
		if filter.Category != "" && s.Category != filter.Category {
			continue
		}
		if filter.Enabled != nil && s.Enabled != *filter.Enabled {
			continue
		}
		cp := *s
		out = append(out, &cp)
	}
	return out, int64(len(out)), nil
}

func (r *memSourceRepo) Update(_ context.Context, s *domain.Source) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sources[s.ID]; !ok {
		return domain.ErrNotFound
	}
	s.UpdatedAt = time.Now().UTC()
	cp := *s
	r.sources[s.ID] = &cp
	return nil
}

func (r *memSourceRepo) UpdateCursorAndStatus(_ context.Context, id uuid.UUID, cursor map[string]any, lastSuccess *time.Time, lastError string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sources[id]
	if !ok {
		return domain.ErrNotFound
	}
	s.CursorState = cursor
	if lastSuccess != nil {
		t := lastSuccess.UTC()
		s.LastSuccessAt = &t
	}
	s.LastError = lastError
	return nil
}

func (r *memSourceRepo) Delete(_ context.Context, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sources[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.sources, id)
	return nil
}

type memRunRepo struct {
	mu   sync.Mutex
	runs []*domain.CollectorRun
}

func (r *memRunRepo) Create(_ context.Context, run *domain.CollectorRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if run.ID == uuid.Nil {
		run.ID = uuid.New()
	}
	cp := *run
	r.runs = append(r.runs, &cp)
	return nil
}

func (r *memRunRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.CollectorRun, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, run := range r.runs {
		if run.ID == id {
			cp := *run
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memRunRepo) Update(_ context.Context, run *domain.CollectorRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, existing := range r.runs {
		if existing.ID == run.ID {
			cp := *run
			r.runs[i] = &cp
			return nil
		}
	}
	return domain.ErrNotFound
}

func (r *memRunRepo) List(_ context.Context, filter domain.CollectorRunFilter) ([]*domain.CollectorRun, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*domain.CollectorRun
	for _, run := range r.runs {
		if filter.SourceID != nil && run.SourceID != *filter.SourceID {
			continue
		}
		if filter.Status != "" && run.Status != filter.Status {
			continue
		}
		cp := *run
		out = append(out, &cp)
	}
	return out, int64(len(out)), nil
}

func (r *memRunRepo) GetLatestBySource(_ context.Context, sourceID uuid.UUID) (*domain.CollectorRun, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.runs) - 1; i >= 0; i-- {
		if r.runs[i].SourceID == sourceID {
			cp := *r.runs[i]
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memRunRepo) GetLatestBySources(_ context.Context, sourceIDs []uuid.UUID) (map[uuid.UUID]*domain.CollectorRun, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[uuid.UUID]*domain.CollectorRun)
	want := make(map[uuid.UUID]struct{}, len(sourceIDs))
	for _, id := range sourceIDs {
		want[id] = struct{}{}
	}
	for _, run := range r.runs {
		if _, ok := want[run.SourceID]; ok {
			cp := *run
			out[run.SourceID] = &cp
		}
	}
	return out, nil
}

type memAuditRepo struct {
	mu      sync.Mutex
	entries []*domain.AuditLog
}

func (r *memAuditRepo) Create(_ context.Context, entry *domain.AuditLog) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *entry
	r.entries = append(r.entries, &cp)
	return nil
}

func (r *memAuditRepo) List(_ context.Context, _ domain.AuditLogFilter) ([]*domain.AuditLog, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries, int64(len(r.entries)), nil
}

type stubCollectorRunner struct {
	mu       sync.Mutex
	called   int
	lastSlug string
	lastOpts collector.RunOptions
	runFn    func(ctx context.Context, slugOrID string, opts collector.RunOptions) (*domain.CollectorRun, error)
}

func (r *stubCollectorRunner) RunSource(ctx context.Context, slugOrID string, opts collector.RunOptions) (*domain.CollectorRun, error) {
	r.mu.Lock()
	r.called++
	r.lastSlug = slugOrID
	r.lastOpts = opts
	fn := r.runFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, slugOrID, opts)
	}
	now := time.Now().UTC()
	return &domain.CollectorRun{
		ID:            uuid.New(),
		SourceID:      uuid.New(),
		SourceSlug:    slugOrID,
		Status:        domain.CollectorRunSucceeded,
		StartedAt:     now,
		FinishedAt:    &now,
		ItemsFetched:  5,
		ItemsUpserted: 3,
		IsBackfill:    opts.IsBackfill,
	}, nil
}

func ctxWithRole(role domain.OrgRole) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.Principal{
		ActorType: domain.ActorTypeUser,
		UserID:    uuid.New(),
		Username:  string(role) + "-user",
		OrgRole:   role,
	})
}

func TestSourceService_RBACAndCustomSourceCRUD(t *testing.T) {
	srcRepo := newMemSourceRepo()
	runRepo := &memRunRepo{}
	auditRepo := &memAuditRepo{}
	runner := &stubCollectorRunner{}

	// Seed a built-in source and a manual source.
	builtinNVD := &domain.Source{
		Slug:         "nvd",
		Name:         "NIST NVD v2",
		Category:     "nvd",
		Region:       "US",
		Protocol:     "nvd_api_v2",
		TrustTier:    domain.TrustTierOfficial,
		PriorityRank: 20,
		ScheduleCron: "0 */15 * * * *",
		Enabled:      true,
		BuiltIn:      true,
	}
	require.NoError(t, srcRepo.Create(context.Background(), builtinNVD))
	require.NoError(t, srcRepo.Create(context.Background(), &domain.Source{
		Slug:         "manual",
		Name:         "Manual User Submissions",
		Category:     "manual",
		Region:       "GLOBAL",
		Protocol:     "manual",
		TrustTier:    domain.TrustTierTrusted,
		PriorityRank: 40,
		Enabled:      true,
		BuiltIn:      true,
	}))

	svc := service.NewSourceService(srcRepo, runRepo, runner, auditRepo)

	adminCtx := ctxWithRole(domain.OrgRoleAdmin)
	analystCtx := ctxWithRole(domain.OrgRoleAnalyst)
	memberCtx := ctxWithRole(domain.OrgRoleMember)

	// Unauthenticated fails with ErrUnauthorized.
	_, _, err := svc.ListSources(context.Background(), domain.SourceFilter{})
	require.ErrorIs(t, err, domain.ErrUnauthorized)

	// Member and Analyst cannot create sources.
	for _, ctx := range []context.Context{memberCtx, analystCtx} {
		_, err := svc.CreateSource(ctx, service.CreateSourceInput{
			Slug:     "vendor-csaf",
			Name:     "Vendor CSAF",
			Protocol: "csaf_2_0",
			Config:   map[string]any{"provider_metadata_url": "https://vendor.example/.well-known/csaf/provider-metadata.json"},
			Enabled:  true,
		})
		require.ErrorIs(t, err, domain.ErrForbidden)
	}

	// Admin validation: unsupported protocol and invalid URL rejected.
	_, err = svc.CreateSource(adminCtx, service.CreateSourceInput{
		Slug:     "bad-proto",
		Name:     "Bad Proto",
		Protocol: "ftp",
		Config:   map[string]any{"feed_url": "https://example.com/feed"},
	})
	require.ErrorIs(t, err, domain.ErrInvalidInput)

	_, err = svc.CreateSource(adminCtx, service.CreateSourceInput{
		Slug:     "missing-url",
		Name:     "Missing URL",
		Protocol: "csaf_2_0",
		Config:   map[string]any{},
	})
	require.ErrorIs(t, err, domain.ErrInvalidInput)

	_, err = svc.CreateSource(adminCtx, service.CreateSourceInput{
		Slug:         "bad-cron",
		Name:         "Bad Cron",
		Protocol:     "rss",
		ScheduleCron: "not a cron",
		Config:       map[string]any{"feed_url": "https://example.com/rss.xml"},
	})
	require.ErrorIs(t, err, domain.ErrInvalidInput)

	// Admin creates valid custom CSAF 2.0 source with default trust tier and priority rank.
	created, err := svc.CreateSource(adminCtx, service.CreateSourceInput{
		Slug:     "paloalto-csaf",
		Name:     "Palo Alto CSAF",
		Protocol: "csaf_2_0",
		Region:   "us",
		Config: map[string]any{
			"provider_metadata_url": "https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json",
		},
		Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "paloalto-csaf", created.Slug)
	assert.Equal(t, "US", created.Region)
	assert.Equal(t, domain.TrustTierTrusted, created.TrustTier)
	assert.Equal(t, 15, created.PriorityRank)
	assert.False(t, created.BuiltIn)

	// Admin updates source (disable, update priority & schedule).
	disabled := false
	newPriority := 12
	newCron := "*/20 * * * *"
	updated, err := svc.UpdateSource(adminCtx, service.UpdateSourceInput{
		IDOrSlug:     created.Slug,
		Enabled:      &disabled,
		PriorityRank: &newPriority,
		ScheduleCron: &newCron,
	})
	require.NoError(t, err)
	assert.False(t, updated.Enabled)
	assert.Equal(t, 12, updated.PriorityRank)
	assert.Equal(t, "*/20 * * * *", updated.ScheduleCron)

	// Deleting a built-in source is forbidden.
	err = svc.DeleteSource(adminCtx, "nvd")
	require.ErrorIs(t, err, domain.ErrForbidden)

	// Deleting custom source succeeds.
	require.NoError(t, svc.DeleteSource(adminCtx, created.ID.String()))
	_, err = svc.GetSource(adminCtx, created.Slug)
	require.ErrorIs(t, err, domain.ErrNotFound)

	// TriggerCollector RBAC: member forbidden; analyst allowed; manual source rejected.
	_, err = svc.TriggerCollector(memberCtx, service.TriggerCollectorInput{IDOrSlug: "nvd"})
	require.ErrorIs(t, err, domain.ErrForbidden)

	_, err = svc.TriggerCollector(analystCtx, service.TriggerCollectorInput{IDOrSlug: "manual"})
	require.ErrorIs(t, err, domain.ErrInvalidInput)

	since := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC)
	run, err := svc.TriggerCollector(analystCtx, service.TriggerCollectorInput{
		IDOrSlug:   "nvd",
		IsBackfill: true,
		Since:      &since,
		Until:      &until,
	})
	require.NoError(t, err)
	assert.Equal(t, domain.CollectorRunSucceeded, run.Status)
	assert.Equal(t, "nvd", runner.lastSlug)
	assert.True(t, runner.lastOpts.IsBackfill)

	// Verify audit logs recorded for create, update, delete, and trigger.
	entries, total, err := auditRepo.List(context.Background(), domain.AuditLogFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(4), total)
	actions := make([]string, 0, len(entries))
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	assert.Equal(t, []string{"source.create", "source.update", "source.delete", "source.trigger"}, actions)

	// ListCollectorRuns filters by source slug and status.
	require.NoError(t, runRepo.Create(context.Background(), &domain.CollectorRun{
		SourceID:   builtinNVD.ID,
		SourceSlug: "nvd",
		Status:     domain.CollectorRunSucceeded,
		StartedAt:  time.Now().UTC(),
	}))
	runs, pageRes, err := svc.ListCollectorRuns(memberCtx, service.ListCollectorRunsInput{
		SourceIDOrSlug: "nvd",
		Status:         domain.CollectorRunSucceeded,
		Page:           domain.PageRequest{Page: 1, PageSize: 10},
	})
	require.NoError(t, err)
	require.Len(t, runs, 1)
	assert.Equal(t, int64(1), pageRes.TotalCount)

	// Agent token without intel:read cannot list sources.
	noScopeAgentCtx := auth.WithPrincipal(context.Background(), &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    uuid.New(),
		Scopes:    []string{domain.ScopeTriageWrite},
	})
	_, _, err = svc.ListSources(noScopeAgentCtx, domain.SourceFilter{})
	require.ErrorIs(t, err, domain.ErrForbidden)
}
