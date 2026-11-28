package ingest_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func setupTestDB(t *testing.T) (*storage.Repositories, *domain.InMemoryEventBus, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_ingest_test"),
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
	bus := domain.NewInMemoryEventBus()

	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return repos, bus, cleanup
}

type eventRecorder struct {
	mu       sync.Mutex
	advEvts  []domain.AdvisoryPublishedEvent
	vulnEvts []domain.VulnerabilityUpdatedEvent
}

func newEventRecorder(bus *domain.InMemoryEventBus) *eventRecorder {
	rec := &eventRecorder{}
	bus.Subscribe(domain.EventAdvisoryPublished, func(_ context.Context, evt domain.DomainEvent) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.advEvts = append(rec.advEvts, evt.(domain.AdvisoryPublishedEvent))
		return nil
	})
	bus.Subscribe(domain.EventVulnerabilityUpdated, func(_ context.Context, evt domain.DomainEvent) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.vulnEvts = append(rec.vulnEvts, evt.(domain.VulnerabilityUpdatedEvent))
		return nil
	})
	return rec
}

func (r *eventRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advEvts = nil
	r.vulnEvts = nil
}

func ptrF(v float64) *float64    { return &v }
func ptrT(t time.Time) *time.Time { u := t.UTC(); return &u }

func TestIngestionPipelineIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, bus, cleanup := setupTestDB(t)
	defer cleanup()

	rec := newEventRecorder(bus)
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})

	// 1. Multi-source CVE merging: NVD (8.8) + Cisco (9.8) -> Canonical Score = 9.8 from Cisco;
	// TWCERT (7.5) does NOT overwrite Canonical Score.
	t.Run("MultiSourceCVEMergingAndPriorityResolution", func(t *testing.T) {
		rec.reset()
		pubNVD := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
		pubCisco := time.Date(2026, 1, 11, 12, 0, 0, 0, time.UTC)
		pubTW := time.Date(2026, 1, 12, 9, 0, 0, 0, time.UTC)

		// Ingest NVD (priority 20, CVSS 8.8)
		nvdRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:      "nvd",
			ExternalID:      "CVE-2026-1001",
			Region:          "US",
			Title:           "Cisco IOS XE Remote Code Execution",
			Summary:         "NVD canonical description for CVE-2026-1001.",
			ContentMarkdown: "NVD details for CVE-2026-1001.",
			Severity:        domain.SeverityHigh,
			CVSSScore:       ptrF(8.8),
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			CVEIDs:          []string{"cve-2026-1001"},
			CWEs:            []string{"CWE-78"},
			PublishedAt:     ptrT(pubNVD),
			RawPayload:      json.RawMessage(`{"id":"CVE-2026-1001","source":"nvd"}`),
		})
		require.NoError(t, err)
		assert.True(t, nvdRes.Created)
		assert.False(t, nvdRes.Unchanged)
		assert.Equal(t, []string{"CVE-2026-1001"}, nvdRes.LinkedCVEIDs)

		vAfterNVD, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-1001")
		require.NoError(t, err)
		assert.Equal(t, domain.SeverityHigh, vAfterNVD.CanonicalSeverity)
		require.NotNil(t, vAfterNVD.CanonicalCVSSScore)
		assert.InDelta(t, 8.8, *vAfterNVD.CanonicalCVSSScore, 0.001)
		assert.Equal(t, "nvd", vAfterNVD.CanonicalScoreSourceSlug)

		// Ingest Cisco PSIRT (priority 10, CVSS 9.8) -> beats NVD
		ciscoRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:      "cisco",
			ExternalID:      "cisco-sa-iosxe-2026-1001",
			Region:          "GLOBAL",
			Title:           "Cisco PSIRT: IOS XE Web UI RCE",
			Summary:         "Cisco advisory summary.",
			ContentMarkdown: "# Cisco PSIRT Advisory\nUpgrade to 17.9.5.",
			Severity:        domain.SeverityCritical,
			CVSSScore:       ptrF(9.8),
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Remediation:     "Upgrade to 17.9.5",
			CVEIDs:          []string{"CVE-2026-1001"},
			CWEs:            []string{"CWE-287"},
			AffectedPackages: []ingest.AffectedPackageInput{
				{
					VendorNorm:            "cisco",
					ProductNorm:           "ios_xe",
					CPE:                   "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
					VersionScheme:         domain.VersionSchemeSemver,
					VersionStart:          "17.0.0",
					VersionStartInclusive: true,
					VersionEnd:            "17.9.5",
					FixedVersion:          "17.9.5",
				},
			},
			References: []ingest.ReferenceInput{
				{URL: "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-2026-1001", Label: "Cisco PSIRT", Tags: []string{"Vendor Advisory"}},
			},
			PublishedAt: ptrT(pubCisco),
			RawPayload:  json.RawMessage(`{"document":{"tracking":{"id":"cisco-sa-iosxe-2026-1001"}}}`),
		})
		require.NoError(t, err)
		assert.True(t, ciscoRes.Created)
		require.Len(t, ciscoRes.Advisory.Affected, 1)
		require.NotNil(t, ciscoRes.Advisory.Affected[0].VulnerabilityID, "single-CVE advisory should link affected_packages.vulnerability_id")

		// Ingest TWCERT (priority 30, CVSS 7.5) -> must NOT overwrite Cisco 9.8
		_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:      "twcert",
			ExternalID:      "TVN-2026-01001",
			Region:          "TW",
			Title:           "Cisco IOS XE 遠端程式碼執行漏洞通告",
			Summary:         "TWCERT/CC 通告。",
			ContentMarkdown: "請儘速修補。",
			Severity:        domain.SeverityHigh,
			CVSSScore:       ptrF(7.5),
			CVEIDs:          []string{"CVE-2026-1001"},
			PublishedAt:     ptrT(pubTW),
		})
		require.NoError(t, err)

		vMerged, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-1001")
		require.NoError(t, err)
		assert.Equal(t, domain.SeverityCritical, vMerged.CanonicalSeverity)
		require.NotNil(t, vMerged.CanonicalCVSSScore)
		assert.InDelta(t, 9.8, *vMerged.CanonicalCVSSScore, 0.001)
		assert.Equal(t, "cisco", vMerged.CanonicalScoreSourceSlug)
		assert.Equal(t, "NVD canonical description for CVE-2026-1001.", vMerged.Summary)
		assert.Equal(t, []string{"CWE-287", "CWE-78"}, vMerged.CWEs)
		assert.Equal(t, 3, vMerged.AdvisoryCount)
		assert.ElementsMatch(t, []string{"US", "GLOBAL", "TW"}, vMerged.Regions)
		assert.ElementsMatch(t, []string{"nvd", "cisco", "twcert"}, vMerged.SourceSlugs)
		require.NotNil(t, vMerged.PublishedAt)
		assert.True(t, vMerged.PublishedAt.Equal(pubNVD))

		assert.Len(t, rec.advEvts, 3)
		assert.Len(t, rec.vulnEvts, 3)
	})

	// 2. CISA KEV override sets is_kev = true + dates while preserving Vendor Canonical Score.
	t.Run("CISAKEVOverridePreservesVendorCanonicalScore", func(t *testing.T) {
		rec.reset()
		kevAdded := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
		kevDue := time.Date(2026, 2, 5, 0, 0, 0, 0, time.UTC)

		_, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:      "cisa-kev",
			ExternalID:      "KEV-CVE-2026-1001",
			Region:          "US",
			Title:           "CISA KEV: Cisco IOS XE RCE",
			Summary:         "Known Exploited Vulnerability catalog entry.",
			Severity:        domain.SeverityUnknown,
			CVEIDs:          []string{"CVE-2026-1001"},
			PublishedAt:     ptrT(kevAdded),
			KEVSignal: &ingest.KEVMetadata{
				DateAdded:      &kevAdded,
				DueDate:        &kevDue,
				RansomwareUse:  true,
				RequiredAction: "Apply updates per vendor instructions.",
				Notes:          "Exploited by ransomware groups.",
			},
		})
		require.NoError(t, err)

		v, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-1001")
		require.NoError(t, err)
		assert.True(t, v.IsKEV)
		require.NotNil(t, v.KEVAddedDate)
		assert.True(t, v.KEVAddedDate.Equal(kevAdded))
		require.NotNil(t, v.KEVDueDate)
		assert.True(t, v.KEVDueDate.Equal(kevDue))
		assert.True(t, v.KEVRansomwareUse)
		assert.Equal(t, "Apply updates per vendor instructions.", v.KEVRequiredAction)

		// Cisco Canonical Score preserved.
		assert.Equal(t, domain.SeverityCritical, v.CanonicalSeverity)
		require.NotNil(t, v.CanonicalCVSSScore)
		assert.InDelta(t, 9.8, *v.CanonicalCVSSScore, 0.001)
		assert.Equal(t, "cisco", v.CanonicalScoreSourceSlug)

		require.Len(t, rec.vulnEvts, 1)
		assert.True(t, rec.vulnEvts[0].KEVAdded)
	})

	// 3. Pre-CVE Advisory (0 CVEs) -> updated later with CVE-2026-9999 -> auto-links & recomputes.
	t.Run("PreCVEAutoLinkingAndMultiCVENullableAffected", func(t *testing.T) {
		rec.reset()
		pubAt := time.Date(2026, 2, 1, 6, 0, 0, 0, time.UTC)

		preRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:      "twcert",
			ExternalID:      "TVN-2026-09999",
			Region:          "TW",
			Title:           "台灣邊界設備零時差漏洞預警",
			Summary:         "尚未指派 CVE 編號之零時差漏洞。",
			ContentMarkdown: "建議暫時關閉外部管理介面。",
			Severity:        domain.SeverityCritical,
			CVSSScore:       ptrF(9.1),
			AffectedPackages: []ingest.AffectedPackageInput{
				{VendorNorm: "acme", ProductNorm: "edge_gateway", VersionEnd: "4.2.0", VersionScheme: domain.VersionSchemeSemver},
			},
			PublishedAt: ptrT(pubAt),
		})
		require.NoError(t, err)
		assert.True(t, preRes.Created)
		assert.Empty(t, preRes.LinkedCVEIDs)
		require.Len(t, preRes.Advisory.Affected, 1)
		assert.Nil(t, preRes.Advisory.Affected[0].VulnerabilityID, "Pre-CVE affected package should have nil vulnerability_id")
		require.Len(t, rec.advEvts, 1)
		assert.True(t, rec.advEvts[0].IsPreCVE)
		assert.Empty(t, rec.vulnEvts)

		// Update the same Pre-CVE Advisory once CVE-2026-9999 is assigned.
		rec.reset()
		linkedRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug:          "twcert",
			ExternalID:          "TVN-2026-09999",
			Region:              "TW",
			Title:               "台灣邊界設備零時差漏洞通告 (CVE-2026-9999)",
			Summary:             "已指派 CVE-2026-9999。",
			ContentMarkdown:     "建議升級至 4.2.1。",
			Severity:            domain.SeverityCritical,
			CVSSScore:           ptrF(9.1),
			ExtractCVEsFromText: true,
			AffectedPackages: []ingest.AffectedPackageInput{
				{VendorNorm: "acme", ProductNorm: "edge_gateway", VersionEnd: "4.2.1", FixedVersion: "4.2.1", VersionScheme: domain.VersionSchemeSemver},
			},
			PublishedAt: ptrT(pubAt),
		})
		require.NoError(t, err)
		assert.True(t, linkedRes.Updated)
		assert.Equal(t, preRes.Advisory.ID, linkedRes.Advisory.ID)
		assert.Equal(t, []string{"CVE-2026-9999"}, linkedRes.LinkedCVEIDs)
		require.Len(t, linkedRes.Advisory.Affected, 1)
		require.NotNil(t, linkedRes.Advisory.Affected[0].VulnerabilityID, "single-CVE update should link affected_packages.vulnerability_id")

		v9999, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-9999")
		require.NoError(t, err)
		assert.Equal(t, domain.SeverityCritical, v9999.CanonicalSeverity)
		require.NotNil(t, v9999.CanonicalCVSSScore)
		assert.InDelta(t, 9.1, *v9999.CanonicalCVSSScore, 0.001)
		assert.Equal(t, "twcert", v9999.CanonicalScoreSourceSlug)

		require.Len(t, rec.advEvts, 1)
		assert.False(t, rec.advEvts[0].IsPreCVE)
		assert.Equal(t, []string{"CVE-2026-9999"}, rec.advEvts[0].CVEIDs)
		require.Len(t, rec.vulnEvts, 1)
		assert.Equal(t, "CVE-2026-9999", rec.vulnEvts[0].CVEID)

		// Multi-CVE advisory leaves affected_packages.vulnerability_id nullable.
		multiRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
			SourceSlug: "fortinet",
			ExternalID: "FG-IR-26-001",
			Title:      "FortiOS Multiple Vulnerabilities",
			Severity:   domain.SeverityHigh,
			CVSSScore:  ptrF(8.4),
			CVEIDs:     []string{"CVE-2026-8001", "CVE-2026-8002"},
			AffectedPackages: []ingest.AffectedPackageInput{
				{VendorNorm: "fortinet", ProductNorm: "fortios", VersionEnd: "7.4.5", VersionScheme: domain.VersionSchemeSemver},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"CVE-2026-8001", "CVE-2026-8002"}, multiRes.LinkedCVEIDs)
		require.Len(t, multiRes.Advisory.Affected, 1)
		assert.Nil(t, multiRes.Advisory.Affected[0].VulnerabilityID, "multi-CVE advisory must leave affected_packages.vulnerability_id nil")
	})

	// 4. Idempotent re-ingestion returns Unchanged: true and emits zero duplicate events.
	t.Run("IdempotentReIngestionSkipsWritesAndEvents", func(t *testing.T) {
		input := ingest.IngestAdvisoryInput{
			SourceSlug:      "jvn",
			ExternalID:      "JVNDB-2026-000100",
			Region:          "JP",
			Title:           "JVN Advisory for CVE-2026-4001",
			Summary:         "Japanese CERT advisory.",
			ContentMarkdown: "Update affected package.",
			Severity:        domain.SeverityMedium,
			CVSSScore:       ptrF(6.5),
			CVEIDs:          []string{"CVE-2026-4001"},
			Tags:            []string{"jp", "web"},
			RawPayload:      json.RawMessage(`{"z":1,"a":2}`),
		}

		first, err := pipeline.IngestAdvisory(ctx, input)
		require.NoError(t, err)
		assert.True(t, first.Created)
		assert.False(t, first.Unchanged)

		rec.reset()
		// Re-ingest with shuffled tags & JSON key order -> must be Unchanged: true with 0 events.
		reingest := input
		reingest.Tags = []string{"web", "jp"}
		reingest.RawPayload = json.RawMessage(`{"a":2,"z":1}`)

		second, err := pipeline.IngestAdvisory(ctx, reingest)
		require.NoError(t, err)
		assert.True(t, second.Unchanged)
		assert.False(t, second.Created)
		assert.False(t, second.Updated)
		assert.Equal(t, first.Advisory.ID, second.Advisory.ID)
		assert.Empty(t, rec.advEvts, "idempotent re-ingestion must not emit duplicate AdvisoryPublishedEvent")
		assert.Empty(t, rec.vulnEvts, "idempotent re-ingestion must not emit duplicate VulnerabilityUpdatedEvent")
	})
}
