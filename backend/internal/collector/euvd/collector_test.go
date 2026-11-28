package euvd_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/euvd"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func newTestHTTPClient() *collector.RateLimitedHTTPClient {
	return collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		MaxRetries:  -1,
		BaseBackoff: time.Millisecond,
		MaxBackoff:  5 * time.Millisecond,
	})
}

func TestMetadata(t *testing.T) {
	col := euvd.New(euvd.Config{})
	assert.Equal(t, "enisa-euvd", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "enisa-euvd", meta.Slug)
	assert.Equal(t, "EU", meta.Region)
	assert.Equal(t, "cert", meta.Category)
	assert.Equal(t, "euvd_api", meta.Protocol)
	assert.Equal(t, 30, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))
}

func TestFetchPaginatedAndMapping(t *testing.T) {
	page0 := loadFixture(t, "search_page0.json")
	page1 := loadFixture(t, "search_page1.json")

	var (
		mu       sync.Mutex
		requests []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.RequestURI())
		mu.Unlock()

		assert.Equal(t, "/api/search", r.URL.Path)
		assert.Equal(t, "2", r.URL.Query().Get("size"))
		assert.Equal(t, "2025-05-01", r.URL.Query().Get("fromUpdatedDate"))
		assert.Equal(t, "2025-05-16", r.URL.Query().Get("toUpdatedDate"))

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page") {
		case "0":
			_, _ = w.Write(page0)
		case "1":
			_, _ = w.Write(page1)
		default:
			_, _ = w.Write([]byte(`{"items":[],"total":3}`))
		}
	}))
	defer srv.Close()

	col := euvd.New(euvd.Config{
		BaseURL:    srv.URL,
		PageSize:   2,
		HTTPClient: newTestHTTPClient(),
	})

	since := time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2025, 5, 16, 23, 59, 59, 0, time.UTC)
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Since:      since,
		Until:      until,
		IsBackfill: true,
	})
	require.NoError(t, err)
	require.Len(t, advisories, 3)
	assert.Len(t, requests, 2)

	// Record 0: exploited single-CVE with GHSA alias, EPSS percentage, 2 affected products.
	adv0 := advisories[0]
	assert.Equal(t, "EUVD-2025-12345", adv0.ExternalID)
	assert.Equal(t, "EU", adv0.Region)
	assert.Equal(t, "CRITICAL", adv0.Severity)
	require.NotNil(t, adv0.CVSSScore)
	assert.InDelta(t, 9.8, *adv0.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", adv0.CVSSVector)
	assert.Equal(t, []string{"CVE-2025-12345"}, adv0.CVEIDs)
	assert.Equal(t, []string{"CWE-78"}, adv0.CWEs)
	assert.Contains(t, adv0.Tags, "exploited")
	assert.Contains(t, adv0.Tags, "GHSA-abcd-1234-efgh")
	assert.Contains(t, adv0.Tags, "assigner:mitre")
	require.NotNil(t, adv0.EPSSScore)
	assert.InDelta(t, 0.742, *adv0.EPSSScore, 0.0001)
	assert.Equal(t, time.Date(2025, 5, 10, 9, 30, 0, 0, time.UTC), adv0.PublishedAt)
	assert.Equal(t, time.Date(2025, 5, 14, 16, 15, 0, 0, time.UTC), adv0.UpdatedAt)
	assert.Equal(t, "https://euvd.enisa.europa.eu/vulnerability/EUVD-2025-12345", adv0.SourceURL)
	assert.Contains(t, adv0.ContentMarkdown, "Active Exploitation Reported")
	assert.Contains(t, adv0.ContentMarkdown, "CVE-2025-12345")
	assert.True(t, json.Valid(adv0.RawPayload))

	require.Len(t, adv0.AffectedPackages, 2)
	assert.Equal(t, "euronet", adv0.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "edge gateway", adv0.AffectedPackages[0].ProductNorm)
	assert.Equal(t, domain.VersionSchemeSemver, adv0.AffectedPackages[0].VersionScheme)
	assert.Equal(t, "4.0.0", adv0.AffectedPackages[0].VersionStart)
	assert.True(t, adv0.AffectedPackages[0].VersionStartInclusive)
	assert.Equal(t, "4.2.1", adv0.AffectedPackages[0].VersionEnd)
	assert.False(t, adv0.AffectedPackages[0].VersionEndInclusive)
	assert.Equal(t, "4.2.1", adv0.AffectedPackages[0].FixedVersion)

	assert.Equal(t, "euronet", adv0.AffectedPackages[1].VendorNorm)
	assert.Equal(t, "edge gateway lts", adv0.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "3.8.5", adv0.AffectedPackages[1].VersionEnd)
	assert.True(t, adv0.AffectedPackages[1].VersionEndInclusive)

	require.GreaterOrEqual(t, len(adv0.References), 4)

	// Record 1: multi-CVE array aliases & exact version.
	adv1 := advisories[1]
	assert.Equal(t, "EUVD-2025-12346", adv1.ExternalID)
	assert.Equal(t, []string{"CVE-2025-12346", "CVE-2025-12347"}, adv1.CVEIDs)
	assert.Equal(t, "HIGH", adv1.Severity)
	require.NotNil(t, adv1.EPSSScore)
	assert.InDelta(t, 0.18, *adv1.EPSSScore, 0.0001)
	require.Len(t, adv1.AffectedPackages, 1)
	assert.Equal(t, domain.VersionSchemeExact, adv1.AffectedPackages[0].VersionScheme)
	assert.Equal(t, "2.4.0", adv1.AffectedPackages[0].VersionStart)
	assert.Equal(t, "2.4.0", adv1.AffectedPackages[0].VersionEnd)

	// Record 2: Pre-CVE EUVD entry (no CVE alias yet, GHSA only).
	adv2 := advisories[2]
	assert.Equal(t, "EUVD-2025-99001", adv2.ExternalID)
	assert.Equal(t, "EU", adv2.Region)
	assert.Empty(t, adv2.CVEIDs)
	assert.False(t, adv2.ExtractCVEs)
	assert.Equal(t, "Pre-CVE Zero-Day Authentication Bypass in NordicSCADA Controller", adv2.Title)
	assert.Contains(t, adv2.Tags, "GHSA-9999-xxxx-yyyy")
	assert.Contains(t, adv2.ContentMarkdown, "Pre-CVE Advisory")

	// Cursor advances to max updated timestamp (2025-05-15T10:45:00Z).
	assert.Equal(t, "2025-05-15T10:45:00Z", nextCursor[euvd.CursorKeyLastUpdatedAt])

	// Verify compatibility with ToIngestInput and deterministic content hash.
	in := collector.ToIngestInput(uuid.New(), euvd.Slug, adv2)
	assert.Empty(t, in.CVEIDs)
	assert.Equal(t, ingest.ComputeContentHash(in), ingest.ComputeContentHash(in))
}

func TestFetchIncrementalCursor(t *testing.T) {
	page0 := loadFixture(t, "search_page0.json")
	page1 := loadFixture(t, "search_page1.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "2025-05-14", r.URL.Query().Get("fromUpdatedDate"))
		assert.Empty(t, r.URL.Query().Get("toUpdatedDate"))

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page") {
		case "0":
			_, _ = w.Write(page0)
		case "1":
			_, _ = w.Write(page1)
		}
	}))
	defer srv.Close()

	col := euvd.New(euvd.Config{
		BaseURL:    srv.URL,
		PageSize:   2,
		HTTPClient: newTestHTTPClient(),
	})

	// Cursor at 2025-05-14T16:15:00Z should skip EUVD-2025-12345 (equal) and EUVD-2025-12346 (older),
	// returning only EUVD-2025-99001 (updated 2025-05-15T10:45:00Z).
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: map[string]any{
			euvd.CursorKeyLastUpdatedAt: "2025-05-14T16:15:00Z",
		},
	})
	require.NoError(t, err)
	require.Len(t, advisories, 1)
	assert.Equal(t, "EUVD-2025-99001", advisories[0].ExternalID)
	assert.Equal(t, "2025-05-15T10:45:00Z", nextCursor[euvd.CursorKeyLastUpdatedAt])
}

func TestFetchLastVulnerabilitiesArrayMode(t *testing.T) {
	fixture := loadFixture(t, "lastvulnerabilities.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/lastvulnerabilities", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer srv.Close()

	col := euvd.New(euvd.Config{
		BaseURL:    srv.URL,
		Endpoint:   "/api/lastvulnerabilities",
		HTTPClient: newTestHTTPClient(),
	})

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advisories, 1)
	assert.Equal(t, "EUVD-2025-55501", advisories[0].ExternalID)
	assert.Equal(t, []string{"CVE-2025-55501"}, advisories[0].CVEIDs)
	assert.Equal(t, "MEDIUM", advisories[0].Severity)
	assert.Equal(t, "2025-05-16T06:00:00Z", nextCursor[euvd.CursorKeyLastUpdatedAt])
}

func TestFetchUpstreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
	}))
	defer srv.Close()

	col := euvd.New(euvd.Config{
		BaseURL:    srv.URL,
		HTTPClient: newTestHTTPClient(),
	})

	_, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 500")
}
