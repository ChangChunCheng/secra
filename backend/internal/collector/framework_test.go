package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/storage"
)

type stubCollector struct {
	slug    string
	meta    collector.SourceMetadata
	fetchFn func(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error)
}

func (c *stubCollector) Slug() string { return c.slug }
func (c *stubCollector) Metadata() collector.SourceMetadata {
	if c.meta.Slug == "" {
		m := c.meta
		m.Slug = c.slug
		return m
	}
	return c.meta
}
func (c *stubCollector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	if c.fetchFn == nil {
		return nil, nil, nil
	}
	return c.fetchFn(ctx, req)
}

func ptrF(v float64) *float64     { return &v }
func ptrT(t time.Time) *time.Time { u := t.UTC(); return &u }

func TestToIngestInput(t *testing.T) {
	srcID := uuid.New()
	pub := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	upd := time.Date(2026, 4, 2, 12, 30, 0, 0, time.UTC)
	kevAdded := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	kevDue := time.Date(2026, 4, 22, 0, 0, 0, 0, time.UTC)

	adv := collector.NormalizedAdvisory{
		ExternalID:      "NVD-CVE-2026-1001",
		Region:          "US",
		Title:           "Critical RCE in Example Server",
		Summary:         "Remote code execution vulnerability.",
		ContentMarkdown: "## Details\nUpgrade immediately.",
		SourceURL:       "https://nvd.nist.gov/vuln/detail/CVE-2026-1001",
		Severity:        "critical",
		CVSSScore:       ptrF(9.8),
		CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation:     "Upgrade to 2.0.1",
		Tags:            []string{"rce", "kev"},
		CWEs:            []string{"CWE-78"},
		CVEIDs:          []string{"CVE-2026-1001"},
		ExtractCVEs:     true,
		AffectedPackages: []collector.NormalizedAffectedPackage{
			{
				VendorNorm:            "example",
				ProductNorm:           "server",
				CPE:                   "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "2.0.1",
				VersionEndInclusive:   false,
				FixedVersion:          "2.0.1",
			},
		},
		References: []collector.NormalizedReference{
			{
				URL:     "https://example.com/advisory/1001",
				RefType: "advisory",
				Label:   "Vendor Advisory",
				Tags:    []string{"patch"},
			},
		},
		KEVSignal: &collector.KEVMetadata{
			DateAdded:      &kevAdded,
			DueDate:        &kevDue,
			RansomwareUse:  true,
			RequiredAction: "Apply vendor updates immediately.",
			Notes:          "Active exploitation observed.",
		},
		EPSSScore:      ptrF(0.95),
		EPSSPercentile: ptrF(0.99),
		PublishedAt:    pub,
		UpdatedAt:      upd,
		RawPayload:     json.RawMessage(`{"raw":true}`),
	}

	in := collector.ToIngestInput(srcID, "nvd", adv)
	require.NotNil(t, in.SourceID)
	assert.Equal(t, srcID, *in.SourceID)
	assert.Equal(t, "nvd", in.SourceSlug)
	assert.Equal(t, "NVD-CVE-2026-1001", in.ExternalID)
	assert.Equal(t, domain.SeverityCritical, in.Severity)
	assert.Equal(t, 9.8, *in.CVSSScore)
	assert.Equal(t, domain.SubmittedByCollector, in.SubmittedByType)
	assert.True(t, in.ExtractCVEsFromText)
	require.Len(t, in.AffectedPackages, 1)
	assert.Equal(t, "2.0.1", in.AffectedPackages[0].FixedVersion)
	require.Len(t, in.References, 1)
	assert.Equal(t, "https://example.com/advisory/1001", in.References[0].URL)
	require.NotNil(t, in.KEVSignal)
	assert.True(t, in.KEVSignal.RansomwareUse)
	assert.Equal(t, pub, *in.PublishedAt)
	assert.Equal(t, upd, *in.UpdatedAt)
	assert.JSONEq(t, `{"raw":true}`, string(in.RawPayload))
}

func TestRegistry(t *testing.T) {
	reg := collector.NewRegistry()

	nvdCol := &stubCollector{slug: "nvd", meta: collector.SourceMetadata{Name: "NVD"}}
	ciscoCol := &stubCollector{slug: "cisco", meta: collector.SourceMetadata{Name: "Cisco"}}

	require.NoError(t, reg.Register(nvdCol))
	require.NoError(t, reg.Register(ciscoCol))

	// Duplicate registration returns ErrConflict.
	err := reg.Register(&stubCollector{slug: "NVD"})
	require.ErrorIs(t, err, domain.ErrConflict)

	// Invalid registrations return ErrInvalidInput.
	require.ErrorIs(t, reg.Register(nil), domain.ErrInvalidInput)
	require.ErrorIs(t, reg.Register(&stubCollector{slug: "   "}), domain.ErrInvalidInput)

	// Get and sorted List.
	got, ok := reg.Get("NVD")
	require.True(t, ok)
	assert.Equal(t, "nvd", got.Slug())

	list := reg.List()
	require.Len(t, list, 2)
	assert.Equal(t, "cisco", list[0].Slug())
	assert.Equal(t, "nvd", list[1].Slug())

	// Register dynamic protocol factory for custom RSS sources.
	require.NoError(t, reg.RegisterFactory("rss", func(src *domain.Source) (collector.Collector, error) {
		return &stubCollector{slug: src.Slug, meta: collector.SourceMetadata{Name: src.Name, Protocol: src.Protocol}}, nil
	}))
	assert.True(t, reg.HasProtocolFactory("RSS"))

	// Static collector takes precedence over dynamic factory.
	resolvedStatic, err := reg.ResolveForSource(&domain.Source{Slug: "cisco", Protocol: "rss"})
	require.NoError(t, err)
	assert.Equal(t, "Cisco", resolvedStatic.Metadata().Name)

	// Dynamic factory instantiates custom RSS source.
	resolvedDynamic, err := reg.ResolveForSource(&domain.Source{Slug: "custom-vendor", Name: "Custom RSS", Protocol: "rss"})
	require.NoError(t, err)
	assert.Equal(t, "custom-vendor", resolvedDynamic.Slug())
	assert.Equal(t, "Custom RSS", resolvedDynamic.Metadata().Name)

	// Unknown slug & protocol returns ErrNotFound.
	_, err = reg.ResolveForSource(&domain.Source{Slug: "unknown", Protocol: "unknown_proto"})
	require.ErrorIs(t, err, domain.ErrNotFound)
}

func TestRateLimitedHTTPClient_PerHostLimitAndUserAgent(t *testing.T) {
	var seenUA atomic.Value
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUA.Store(r.Header.Get("User-Agent"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"host":"one"}`))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"host":"two"}`))
	}))
	defer srv2.Close()

	// Allow 2 requests per 200ms (burst=2, refill=100ms/req) on srv1; unlimited on srv2.
	client := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		Timeout:    5 * time.Second,
		MaxRetries: 1,
		HostLimits: map[string]collector.HostRateLimit{
			srv1.Listener.Addr().String(): {Requests: 2, Window: 200 * time.Millisecond, Burst: 2},
		},
	})

	ctx := context.Background()

	// 4 requests to srv1: first 2 consume burst, 3rd waits ~100ms, 4th waits ~100ms -> total >= 160ms.
	start := time.Now()
	for i := 0; i < 4; i++ {
		body, _, status, err := client.GetBytes(ctx, srv1.URL, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.JSONEq(t, `{"host":"one"}`, string(body))
	}
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 150*time.Millisecond, "per-host rate limiter should throttle 4 requests beyond burst=2")
	assert.Equal(t, collector.DefaultUserAgent, seenUA.Load())

	// Second host should remain unthrottled even immediately after srv1 exhausted its bucket.
	start2 := time.Now()
	for i := 0; i < 3; i++ {
		var payload map[string]string
		_, err := client.GetJSON(ctx, srv2.URL, nil, &payload)
		require.NoError(t, err)
		assert.Equal(t, "two", payload["host"])
	}
	assert.Less(t, time.Since(start2), 150*time.Millisecond, "independent host should not be throttled by srv1 bucket")
}

func TestRateLimitedHTTPClient_RetryOn429And503(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		switch n {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer srv.Close()

	client := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		Timeout:     5 * time.Second,
		MaxRetries:  3,
		BaseBackoff: 20 * time.Millisecond,
		MaxBackoff:  2 * time.Second,
		RandFloat64: func() float64 { return 0.5 },
	})

	start := time.Now()
	var result map[string]string
	_, err := client.GetJSON(context.Background(), srv.URL, nil, &result)
	require.NoError(t, err)
	assert.Equal(t, "ok", result["status"])
	assert.Equal(t, int32(3), atomic.LoadInt32(&attempts))
	// Must have honored Retry-After: 1s on the 429 response.
	assert.GreaterOrEqual(t, time.Since(start), 900*time.Millisecond)

	// Verify non-retryable 404 returns HTTPStatusError immediately without retries.
	var notFoundAttempts int32
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&notFoundAttempts, 1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv404.Close()

	_, _, statusCode, err := client.GetBytes(context.Background(), srv404.URL, nil)
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, statusCode)
	var httpErr *collector.HTTPStatusError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusNotFound, httpErr.StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(&notFoundAttempts))
}

func setupCollectorTestDB(t *testing.T) (*storage.Repositories, *ingest.Pipeline, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_collector_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start pgvector/pgvector:pg17 container")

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
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        domain.NewInMemoryEventBus(),
	})

	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return repos, pipeline, cleanup
}

func TestScheduler_FaultIsolationAndStartupBackfillIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, pipeline, cleanup := setupCollectorTestDB(t)
	defer cleanup()

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// Pre-populate cursors on cisco and fortinet so we can prove failed/panicking runs DO NOT overwrite cursor_state.
	ciscoSrc, err := repos.Sources.GetBySlug(ctx, "cisco")
	require.NoError(t, err)
	require.NoError(t, repos.Sources.UpdateCursorAndStatus(ctx, ciscoSrc.ID, map[string]any{"watermark": "cisco-prev"}, nil, ""))

	fortinetSrc, err := repos.Sources.GetBySlug(ctx, "fortinet")
	require.NoError(t, err)
	require.NoError(t, repos.Sources.UpdateCursorAndStatus(ctx, fortinetSrc.ID, map[string]any{"watermark": "fortinet-prev"}, nil, ""))

	reg := collector.NewRegistry()

	// 1. Panicking collector.
	reg.MustRegister(&stubCollector{
		slug: "cisco",
		fetchFn: func(_ context.Context, _ collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
			panic("unexpected upstream JSON schema panic")
		},
	})

	// 2. Erroring collector.
	reg.MustRegister(&stubCollector{
		slug: "fortinet",
		fetchFn: func(_ context.Context, _ collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
			return nil, map[string]any{"watermark": "must-not-persist"}, errors.New("upstream 503 service unavailable")
		},
	})

	// 3. Healthy sibling collector.
	reg.MustRegister(&stubCollector{
		slug: "nvd",
		fetchFn: func(_ context.Context, _ collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
			return []collector.NormalizedAdvisory{
				{
					ExternalID:  "CVE-2026-4001",
					Region:      "US",
					Title:       "Critical Auth Bypass in Gateway",
					Summary:     "Unauthenticated bypass vulnerability.",
					Severity:    "CRITICAL",
					CVSSScore:   ptrF(9.8),
					CVEIDs:      []string{"CVE-2026-4001"},
					PublishedAt: fixedNow.Add(-24 * time.Hour),
				},
				{
					ExternalID:  "CVE-2026-4002",
					Region:      "US",
					Title:       "High XSS in Admin Portal",
					Summary:     "Stored XSS in dashboard.",
					Severity:    "HIGH",
					CVSSScore:   ptrF(7.5),
					CVEIDs:      []string{"CVE-2026-4002"},
					PublishedAt: fixedNow.Add(-12 * time.Hour),
				},
			}, map[string]any{"lastModified": "2026-06-15T12:00:00Z"}, nil
		},
	})

	sched := collector.NewScheduler(collector.SchedulerDeps{
		Registry:            reg,
		Sources:             repos.Sources,
		Runs:                repos.CollectorRuns,
		Pipeline:            pipeline,
		Now:                 func() time.Time { return fixedNow },
		DefaultBackfillDays: 90,
	})

	t.Run("FaultIsolationInSameCycle", func(t *testing.T) {
		runs := sched.RunCycle(ctx)
		require.Len(t, runs, 3)

		runBySlug := make(map[string]*domain.CollectorRun, len(runs))
		for _, r := range runs {
			runBySlug[r.SourceSlug] = r
		}

		// Panicking collector failed gracefully without overwriting cursor_state.
		ciscoRun := runBySlug["cisco"]
		require.NotNil(t, ciscoRun)
		assert.Equal(t, domain.CollectorRunFailed, ciscoRun.Status)
		assert.Contains(t, ciscoRun.ErrorMessage, "panicked")
		assert.NotNil(t, ciscoRun.FinishedAt)

		ciscoAfter, err := repos.Sources.GetBySlug(ctx, "cisco")
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunFailed, ciscoAfter.LastRunStatus)
		assert.Contains(t, ciscoAfter.LastError, "panicked")
		assert.Equal(t, "cisco-prev", ciscoAfter.CursorState["watermark"])
		assert.Nil(t, ciscoAfter.LastSuccessAt)

		// Erroring collector failed gracefully without overwriting cursor_state.
		fortiRun := runBySlug["fortinet"]
		require.NotNil(t, fortiRun)
		assert.Equal(t, domain.CollectorRunFailed, fortiRun.Status)
		assert.Contains(t, fortiRun.ErrorMessage, "503")

		fortiAfter, err := repos.Sources.GetBySlug(ctx, "fortinet")
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunFailed, fortiAfter.LastRunStatus)
		assert.Contains(t, fortiAfter.LastError, "503")
		assert.Equal(t, "fortinet-prev", fortiAfter.CursorState["watermark"])

		// Healthy sibling succeeded, persisted advisories & vulnerabilities, and advanced cursor_state!
		nvdRun := runBySlug["nvd"]
		require.NotNil(t, nvdRun)
		assert.Equal(t, domain.CollectorRunSucceeded, nvdRun.Status)
		assert.Equal(t, 2, nvdRun.ItemsFetched)
		assert.Equal(t, 2, nvdRun.ItemsUpserted)
		assert.Empty(t, nvdRun.ErrorMessage)

		nvdAfter, err := repos.Sources.GetBySlug(ctx, "nvd")
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunSucceeded, nvdAfter.LastRunStatus)
		assert.Empty(t, nvdAfter.LastError)
		require.NotNil(t, nvdAfter.LastSuccessAt)
		assert.Equal(t, "2026-06-15T12:00:00Z", nvdAfter.CursorState["lastModified"])

		vuln, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-4001")
		require.NoError(t, err)
		assert.Equal(t, domain.SeverityCritical, vuln.CanonicalSeverity)
		require.NotNil(t, vuln.CanonicalCVSSScore)
		assert.InDelta(t, 9.8, *vuln.CanonicalCVSSScore, 0.001)

		// Re-running nvd with identical payloads is idempotent (fetched=2, upserted=0).
		secondRun, err := sched.RunSource(ctx, "nvd", collector.RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunSucceeded, secondRun.Status)
		assert.Equal(t, 2, secondRun.ItemsFetched)
		assert.Equal(t, 0, secondRun.ItemsUpserted)
	})

	t.Run("PartialIngestionRecordsPartialStatus", func(t *testing.T) {
		reg.MustRegister(&stubCollector{
			slug: "f5",
			fetchFn: func(_ context.Context, _ collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
				return []collector.NormalizedAdvisory{
					{
						ExternalID: "K00010001",
						Title:      "Valid F5 Advisory",
						Severity:   "HIGH",
						CVEIDs:     []string{"CVE-2026-5001"},
					},
					{
						ExternalID: "", // Invalid: missing external_id triggers ingest validation error
						Title:      "Broken F5 Advisory",
					},
				}, map[string]any{"cursor": "should-not-advance"}, nil
			},
		})

		run, err := sched.RunSource(ctx, "f5", collector.RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunPartial, run.Status)
		assert.Equal(t, 2, run.ItemsFetched)
		assert.Equal(t, 1, run.ItemsUpserted)
		assert.Contains(t, run.ErrorMessage, "1/2 advisories failed ingestion")

		f5Src, err := repos.Sources.GetBySlug(ctx, "f5")
		require.NoError(t, err)
		assert.Empty(t, f5Src.CursorState, "partial failure should preserve previous empty cursor")
		assert.Contains(t, f5Src.LastError, "1/2 advisories failed ingestion")
	})

	t.Run("StartupBackfillPolicy", func(t *testing.T) {
		var (
			mu          sync.Mutex
			capturedReq = make(map[string]collector.FetchRequest)
		)

		// cisa-kev has empty cursor & nil last_success_at -> must receive full catalog (Since.IsZero()).
		reg.MustRegister(&stubCollector{
			slug: "cisa-kev",
			fetchFn: func(_ context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
				mu.Lock()
				capturedReq["cisa-kev"] = req
				mu.Unlock()
				return []collector.NormalizedAdvisory{
					{
						ExternalID: "KEV-CVE-2026-9001",
						Title:      "Actively Exploited Flaw",
						Severity:   "CRITICAL",
						CVEIDs:     []string{"CVE-2026-9001"},
						KEVSignal: &collector.KEVMetadata{
							DateAdded:      ptrT(fixedNow),
							RansomwareUse:  true,
							RequiredAction: "Patch immediately",
						},
					},
				}, map[string]any{"catalogVersion": "2026.06.15"}, nil
			},
		})

		// enisa-euvd has empty cursor & nil last_success_at -> must receive 90-day window.
		reg.MustRegister(&stubCollector{
			slug: "enisa-euvd",
			fetchFn: func(_ context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
				mu.Lock()
				capturedReq["enisa-euvd"] = req
				mu.Unlock()
				return nil, map[string]any{"syncedAt": fixedNow.Format(time.RFC3339)}, nil
			},
		})

		backfillRuns := sched.StartupBackfill(ctx, 90)
		ranSlugs := make(map[string]*domain.CollectorRun, len(backfillRuns))
		for _, r := range backfillRuns {
			ranSlugs[r.SourceSlug] = r
		}

		// nvd already succeeded earlier (cursor_state non-empty & last_success_at != nil) -> MUST be skipped!
		_, nvdRan := ranSlugs["nvd"]
		assert.False(t, nvdRan, "already-initialized source nvd must be skipped by StartupBackfill")

		// cisa-kev -> full catalog (Since.IsZero(), IsBackfill=true).
		kevReq, ok := capturedReq["cisa-kev"]
		require.True(t, ok, "cisa-kev must run during StartupBackfill")
		assert.True(t, kevReq.IsBackfill)
		assert.True(t, kevReq.Since.IsZero(), "cisa-kev startup backfill must request full catalog (zero Since)")

		kevVuln, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-9001")
		require.NoError(t, err)
		assert.True(t, kevVuln.IsKEV)

		// enisa-euvd -> 90-day backfill window (fixedNow - 90 days).
		euvdReq, ok := capturedReq["enisa-euvd"]
		require.True(t, ok, "enisa-euvd must run during StartupBackfill")
		assert.True(t, euvdReq.IsBackfill)
		expectedSince := fixedNow.AddDate(0, 0, -90)
		assert.Equal(t, expectedSince, euvdReq.Since)
		assert.Equal(t, fixedNow, euvdReq.Until)
	})

	t.Run("DynamicCollectorAndCronLifecycle", func(t *testing.T) {
		require.NoError(t, reg.RegisterFactory("rss", func(src *domain.Source) (collector.Collector, error) {
			return &stubCollector{
				slug: src.Slug,
				fetchFn: func(_ context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
					return []collector.NormalizedAdvisory{
						{
							ExternalID: fmt.Sprintf("%s-001", src.Slug),
							Title:      fmt.Sprintf("Dynamic Advisory from %v", req.Config["feed_url"]),
							Severity:   "MEDIUM",
						},
					}, map[string]any{"lastGUID": "001"}, nil
				},
			}, nil
		}))

		customSrc := &domain.Source{
			Slug:         "acme-rss",
			Name:         "ACME Security RSS",
			Category:     "vendor",
			Region:       "GLOBAL",
			Protocol:     "rss",
			TrustTier:    domain.TrustTierTrusted,
			PriorityRank: 15,
			ScheduleCron: "*/30 * * * *", // 5-field cron expression
			Config:       map[string]any{"feed_url": "https://acme.example/security.rss"},
			Enabled:      true,
			BuiltIn:      false,
		}
		require.NoError(t, repos.Sources.Create(ctx, customSrc))

		run, err := sched.RunSource(ctx, "acme-rss", collector.RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, domain.CollectorRunSucceeded, run.Status)
		assert.Equal(t, 1, run.ItemsFetched)
		assert.Equal(t, 1, run.ItemsUpserted)

		// Verify Scheduler.Start + Reload + Stop with mixed 5-field and 6-field cron expressions.
		require.NoError(t, sched.Start(ctx))
		require.NoError(t, sched.Reload(ctx))
		sched.Stop()
	})
}
