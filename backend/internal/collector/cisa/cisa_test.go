package cisa_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/cisa"
	"github.com/ChangChunCheng/secra/internal/collector/nvd"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func TestCISAKEVCollector_FullCatalogAndIncrementalSkip(t *testing.T) {
	kevBody := loadFixture(t, "kev.json")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(kevBody)
	}))
	defer srv.Close()

	col := cisa.NewKEV(nil, cisa.KEVConfig{FeedURL: srv.URL})
	assert.Equal(t, "cisa-kev", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "cisa-kev", meta.Slug)
	assert.Equal(t, "US", meta.Region)
	assert.Equal(t, "kev", meta.Category)
	assert.Equal(t, "cisa_kev", meta.Protocol)
	assert.Equal(t, 30, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))

	// 1. Initial full catalog fetch.
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		IsBackfill: true,
	})
	require.NoError(t, err)
	require.Len(t, advisories, 2)
	assert.Equal(t, "2025.02.14", nextCursor[cisa.KEVCursorCatalogVersion])
	assert.Equal(t, "2025-02-14T15:30:00.0000Z", nextCursor[cisa.KEVCursorDateReleased])
	assert.Equal(t, 2, nextCursor[cisa.KEVCursorCount])

	// First entry: Ransomware == Known
	ivanti := advisories[0]
	assert.Equal(t, "CISA-KEV-CVE-2025-0282", ivanti.ExternalID)
	assert.Equal(t, "US", ivanti.Region)
	assert.Equal(t, []string{"CVE-2025-0282"}, ivanti.CVEIDs)
	assert.Equal(t, []string{"CWE-121"}, ivanti.CWEs)
	assert.Contains(t, ivanti.Title, "Ivanti Connect Secure")
	assert.Contains(t, ivanti.Summary, "stack-based buffer overflow")
	assert.Contains(t, ivanti.Remediation, "Apply mitigations per vendor instructions")
	assert.Contains(t, ivanti.ContentMarkdown, "# CISA KEV: CVE-2025-0282")
	assert.Contains(t, ivanti.ContentMarkdown, "Known Ransomware Campaign Use**: Known")
	assert.Contains(t, ivanti.Tags, "ransomware")
	assert.True(t, json.Valid(ivanti.RawPayload))

	require.NotNil(t, ivanti.KEVSignal)
	assert.True(t, ivanti.KEVSignal.RansomwareUse)
	require.NotNil(t, ivanti.KEVSignal.DateAdded)
	assert.Equal(t, "2025-01-08", ivanti.KEVSignal.DateAdded.Format("2006-01-02"))
	require.NotNil(t, ivanti.KEVSignal.DueDate)
	assert.Equal(t, "2025-01-15", ivanti.KEVSignal.DueDate.Format("2006-01-02"))
	assert.Equal(t, ivanti.Remediation, ivanti.KEVSignal.RequiredAction)

	require.Len(t, ivanti.AffectedPackages, 1)
	assert.Equal(t, "ivanti", ivanti.AffectedPackages[0].VendorNorm)
	assert.Contains(t, ivanti.AffectedPackages[0].ProductNorm, "connect_secure")

	require.Len(t, ivanti.References, 2)
	assert.Equal(t, "https://forums.ivanti.com/s/article/Security-Advisory-Ivanti-Connect-Secure-Policy-Secure-ZTA-Gateways-CVE-2025-0282-CVE-2025-0283", ivanti.References[0].URL)
	assert.Equal(t, "https://nvd.nist.gov/vuln/detail/CVE-2025-0282", ivanti.References[1].URL)
	assert.Equal(t, "nvd", ivanti.References[1].RefType)

	// Second entry: Ransomware == Unknown
	forti := advisories[1]
	assert.Equal(t, "CISA-KEV-CVE-2024-55591", forti.ExternalID)
	require.NotNil(t, forti.KEVSignal)
	assert.False(t, forti.KEVSignal.RansomwareUse)
	assert.NotContains(t, forti.Tags, "ransomware")

	// 2. Incremental poll with matching cursor -> 0 advisories emitted.
	unchanged, sameCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: nextCursor,
	})
	require.NoError(t, err)
	assert.Empty(t, unchanged)
	assert.Equal(t, "2025.02.14", sameCursor[cisa.KEVCursorCatalogVersion])

	// 3. Explicit backfill ignores unchanged cursor and returns full catalog.
	backfilled, _, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor:     nextCursor,
		IsBackfill: true,
	})
	require.NoError(t, err)
	assert.Len(t, backfilled, 2)

	// 4. Date range filtering by dateAdded.
	filtered, _, err := col.Fetch(context.Background(), collector.FetchRequest{
		Since:      time.Date(2025, 1, 10, 0, 0, 0, 0, time.UTC),
		Until:      time.Date(2025, 1, 20, 0, 0, 0, 0, time.UTC),
		IsBackfill: true,
	})
	require.NoError(t, err)
	require.Len(t, filtered, 1)
	assert.Equal(t, "CISA-KEV-CVE-2024-55591", filtered[0].ExternalID)
	assert.Equal(t, int32(4), hits.Load())
}

func TestCISAAdvisoriesCollector_RSSWithCSAFAndPreCVE(t *testing.T) {
	rssTemplate := string(loadFixture(t, "advisories_rss.xml"))
	csafJSON := loadFixture(t, "icsa-25-045-01.csaf.json")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/all.xml":
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write([]byte(strings.ReplaceAll(rssTemplate, "__BASE_URL__", srv.URL)))
		case "/csaf/icsa-25-045-01.json":
			w.Header().Set("Content-Type", "application/csaf+json")
			_, _ = w.Write(csafJSON)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	col := cisa.NewAdvisories(nil, cisa.AdvisoriesConfig{
		FeedURL: srv.URL + "/all.xml",
	})
	assert.Equal(t, "cisa-advisories", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "cisa-advisories", meta.Slug)
	assert.Equal(t, "US", meta.Region)
	assert.Equal(t, "cert", meta.Category)
	assert.Equal(t, "csaf_2_0", meta.Protocol)
	assert.Equal(t, 30, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advisories, 3)

	// Cursor advances to max(published_at, updated_at) -> CSAF current_release_date 2025-02-14T14:00:00Z.
	assert.Equal(t, "2025-02-14T14:00:00Z", nextCursor[cisa.AdvisoriesCursorLastPublished])

	// 1) ICS Advisory enriched via linked CSAF 2.0 JSON.
	icsa := advisories[0]
	assert.Equal(t, "ICSA-25-045-01", icsa.ExternalID)
	assert.Equal(t, "US", icsa.Region)
	assert.Equal(t, []string{"CVE-2025-20001", "CVE-2025-20002"}, icsa.CVEIDs)
	assert.Equal(t, []string{"CWE-122", "CWE-284"}, icsa.CWEs)
	assert.Equal(t, "CRITICAL", icsa.Severity)
	require.NotNil(t, icsa.CVSSScore)
	assert.InDelta(t, 9.8, *icsa.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", icsa.CVSSVector)
	assert.Contains(t, icsa.Remediation, "Update SCALANCE X-200 firmware to version 5.2.5")
	assert.Contains(t, icsa.ContentMarkdown, "## CSAF Details")
	assert.Contains(t, icsa.Tags, "ics-advisory")
	assert.Contains(t, icsa.Tags, "csaf-2.0")
	assert.True(t, json.Valid(icsa.RawPayload))

	require.Len(t, icsa.AffectedPackages, 1)
	assert.Equal(t, "siemens", icsa.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "scalance_x-200", icsa.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "cpe:2.3:o:siemens:scalance_x-200_firmware:*:*:*:*:*:*:*:*", icsa.AffectedPackages[0].CPE)
	assert.Equal(t, "5.2.5", icsa.AffectedPackages[0].VersionEnd)
	assert.False(t, icsa.AffectedPackages[0].VersionEndInclusive)

	// 2) Cybersecurity Advisory (AA25-123A) with rich HTML converted to Markdown and 2 CVEs.
	aa := advisories[1]
	assert.Equal(t, "AA25-123A", aa.ExternalID)
	assert.Equal(t, []string{"CVE-2024-55591", "CVE-2025-0282"}, aa.CVEIDs)
	assert.Contains(t, aa.ContentMarkdown, "## Overview")
	assert.Contains(t, aa.ContentMarkdown, "**CVE-2025-0282**")
	assert.Contains(t, aa.ContentMarkdown, "- Apply vendor security patches immediately.")
	assert.Contains(t, aa.ContentMarkdown, "[CISA Hunt Guide](https://www.cisa.gov/resources-tools/hunt-guide)")
	assert.Contains(t, aa.Tags, "cybersecurity-advisory")
	assert.NotContains(t, aa.Tags, "pre-cve")

	// 3) Pre-CVE Advisory with 0 CVEs.
	preCVE := advisories[2]
	assert.True(t, strings.HasPrefix(preCVE.ExternalID, "CISA-"))
	assert.Empty(t, preCVE.CVEIDs, "Pre-CVE notice must have 0 CVE IDs")
	assert.True(t, preCVE.ExtractCVEs)
	assert.Contains(t, preCVE.Tags, "pre-cve")
	assert.Contains(t, preCVE.ContentMarkdown, "disable WAN management interfaces")

	// 4) Incremental fetch using cursor after 2025-02-13T00:00:00Z only returns items > cursor (ICSA + AA).
	inc, incCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: map[string]any{
			cisa.AdvisoriesCursorLastPublished: "2025-02-13T00:00:00Z",
		},
	})
	require.NoError(t, err)
	require.Len(t, inc, 2)
	assert.Equal(t, "ICSA-25-045-01", inc[0].ExternalID)
	assert.Equal(t, "AA25-123A", inc[1].ExternalID)
	assert.Equal(t, "2025-02-14T14:00:00Z", incCursor[cisa.AdvisoriesCursorLastPublished])

	// 5) Incremental fetch with latest cursor yields 0 items and preserves cursor.
	none, sameCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: nextCursor,
	})
	require.NoError(t, err)
	assert.Empty(t, none)
	assert.Equal(t, "2025-02-14T14:00:00Z", sameCursor[cisa.AdvisoriesCursorLastPublished])
}

func TestCISAAdvisoriesCollector_AtomAndCSAFGracefulDegradation(t *testing.T) {
	atomBody := loadFixture(t, "advisories_atom.xml")
	rssTemplate := string(loadFixture(t, "advisories_rss.xml"))

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/atom.xml":
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = w.Write(atomBody)
		case "/rss-broken-csaf.xml":
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write([]byte(strings.ReplaceAll(rssTemplate, "__BASE_URL__", srv.URL)))
		case "/csaf/icsa-25-045-01.json":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	httpClient := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		MaxRetries: -1,
	})

	// Atom feed parsing
	atomCol := cisa.NewAdvisories(httpClient, cisa.AdvisoriesConfig{
		FeedURL: srv.URL + "/atom.xml",
	})
	atomAdvs, atomCursor, err := atomCol.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, atomAdvs, 1)
	assert.Equal(t, "AA25-130A", atomAdvs[0].ExternalID)
	assert.Equal(t, []string{"CVE-2025-30010"}, atomAdvs[0].CVEIDs)
	assert.Equal(t, "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-130a", atomAdvs[0].SourceURL)
	assert.Equal(t, "2025-02-15T10:00:00Z", atomCursor[cisa.AdvisoriesCursorLastPublished])

	// CSAF 404 degrades gracefully to RSS-only advisory data without failing the feed.
	rssCol := cisa.NewAdvisories(httpClient, cisa.AdvisoriesConfig{
		FeedURL: srv.URL + "/rss-broken-csaf.xml",
	})
	rssAdvs, _, err := rssCol.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, rssAdvs, 3)
	assert.Equal(t, "ICSA-25-045-01", rssAdvs[0].ExternalID)
	assert.Equal(t, []string{"CVE-2025-20001"}, rssAdvs[0].CVEIDs)
	assert.NotContains(t, rssAdvs[0].Tags, "csaf-2.0")
}

func TestUSGovernmentCollectors_RegistryAndToIngestInputIntegration(t *testing.T) {
	t.Setenv(nvd.EnvAPIKey, "")

	nvdPage1, err := os.ReadFile(filepath.Join("..", "nvd", "testdata", "page1.json"))
	require.NoError(t, err)
	nvdPage2, err := os.ReadFile(filepath.Join("..", "nvd", "testdata", "page2.json"))
	require.NoError(t, err)
	kevBody := loadFixture(t, "kev.json")
	rssTemplate := string(loadFixture(t, "advisories_rss.xml"))
	csafBody := loadFixture(t, "icsa-25-045-01.csaf.json")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nvd":
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("startIndex") == "2" {
				_, _ = w.Write(nvdPage2)
			} else {
				_, _ = w.Write(nvdPage1)
			}
		case "/kev.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(kevBody)
		case "/advisories.xml":
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write([]byte(strings.ReplaceAll(rssTemplate, "__BASE_URL__", srv.URL)))
		case "/csaf/icsa-25-045-01.json":
			w.Header().Set("Content-Type", "application/csaf+json")
			_, _ = w.Write(csafBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	httpClient := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	})

	registry := collector.NewRegistry()
	require.NoError(t, nvd.Register(registry, httpClient, nvd.Config{
		BaseURL:        srv.URL + "/nvd",
		ResultsPerPage: 2,
		Now:            func() time.Time { return time.Date(2025, 2, 15, 12, 0, 0, 0, time.UTC) },
	}))
	require.NoError(t, cisa.RegisterAll(
		registry,
		httpClient,
		cisa.KEVConfig{FeedURL: srv.URL + "/kev.json"},
		cisa.AdvisoriesConfig{FeedURL: srv.URL + "/advisories.xml"},
	))

	require.Len(t, registry.List(), 3)

	sources := []*domain.Source{
		{
			ID:           uuid.New(),
			Slug:         "nvd",
			Region:       "US",
			Protocol:     "nvd_api_v2",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 20,
		},
		{
			ID:           uuid.New(),
			Slug:         "cisa-kev",
			Region:       "US",
			Protocol:     "cisa_kev",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
		},
		{
			ID:           uuid.New(),
			Slug:         "cisa-advisories",
			Region:       "US",
			Protocol:     "csaf_2_0",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
		},
	}

	expectedCounts := map[string]int{
		"nvd":             4,
		"cisa-kev":        2,
		"cisa-advisories": 3,
	}

	for _, src := range sources {
		col, err := registry.ResolveForSource(src)
		require.NoError(t, err)

		advs, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
			IsBackfill: true,
		})
		require.NoError(t, err, "collector %s failed", src.Slug)
		require.Len(t, advs, expectedCounts[src.Slug], "unexpected advisory count for %s", src.Slug)
		assert.NotEmpty(t, nextCursor, "collector %s must produce a persisted cursor", src.Slug)

		for _, adv := range advs {
			in := collector.ToIngestInput(src.ID, src.Slug, adv)
			require.NotNil(t, in.SourceID)
			assert.Equal(t, src.ID, *in.SourceID)
			assert.Equal(t, src.Slug, in.SourceSlug)
			assert.NotEmpty(t, strings.TrimSpace(in.ExternalID))
			assert.NotEmpty(t, strings.TrimSpace(in.Title))
			assert.Equal(t, "US", in.Region)
			assert.Equal(t, domain.SubmittedByCollector, in.SubmittedByType)
			assert.True(t, json.Valid(in.RawPayload), "raw payload must be valid JSON for %s/%s", src.Slug, in.ExternalID)

			if in.CVSSScore != nil {
				assert.GreaterOrEqual(t, *in.CVSSScore, 0.0)
				assert.LessOrEqual(t, *in.CVSSScore, 10.0)
			}

			if src.Slug == "cisa-kev" {
				require.NotNil(t, in.KEVSignal, "cisa-kev must populate KEVSignal")
				assert.NotNil(t, in.KEVSignal.DateAdded)
				assert.NotNil(t, in.KEVSignal.DueDate)
			}

			// Verify deterministic content hash & CVE normalization compatibility with ingest.Pipeline.
			h1 := ingest.ComputeContentHash(in)
			h2 := ingest.ComputeContentHash(in)
			assert.NotEmpty(t, h1)
			assert.Equal(t, h1, h2)
			_ = ingest.NormalizeCVEIDs(in.CVEIDs, in.ExtractCVEsFromText, in.Title, in.Summary, in.ContentMarkdown)
		}
	}
}
