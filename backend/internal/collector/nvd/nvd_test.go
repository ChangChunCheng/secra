package nvd_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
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

func TestNVDCollector_MetadataAndRegistration(t *testing.T) {
	t.Setenv(nvd.EnvAPIKey, "")

	reg := collector.NewRegistry()
	err := nvd.Register(reg, nil, nvd.Config{})
	require.NoError(t, err)

	col, ok := reg.Get("nvd")
	require.True(t, ok)
	assert.Equal(t, "nvd", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "nvd", meta.Slug)
	assert.Equal(t, "US", meta.Region)
	assert.Equal(t, "nvd", meta.Category)
	assert.Equal(t, "nvd_api_v2", meta.Protocol)
	assert.Equal(t, 20, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))

	resolved, err := reg.ResolveForSource(&domain.Source{
		Slug:     "nvd",
		Protocol: "nvd_api_v2",
	})
	require.NoError(t, err)
	assert.Equal(t, "nvd", resolved.Slug())
}

func TestNVDCollector_RateLimitAdaptation(t *testing.T) {
	assert.Equal(t, collector.HostRateLimit{Requests: 5, Window: 30 * time.Second}, nvd.RateLimitForAPIKey(""))
	assert.Equal(t, collector.HostRateLimit{Requests: 5, Window: 30 * time.Second}, nvd.RateLimitForAPIKey("   "))
	assert.Equal(t, collector.HostRateLimit{Requests: 50, Window: 30 * time.Second}, nvd.RateLimitForAPIKey("secret-nvd-key"))
}

func TestNVDCollector_MultiPageFetchAndNormalization(t *testing.T) {
	t.Setenv(nvd.EnvAPIKey, "")

	page1 := loadFixture(t, "page1.json")
	page2 := loadFixture(t, "page2.json")

	var (
		mu       sync.Mutex
		requests []http.Request
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, *r.Clone(context.Background()))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("startIndex") {
		case "0":
			_, _ = w.Write(page1)
		case "2":
			_, _ = w.Write(page2)
		default:
			t.Errorf("unexpected startIndex: %s", r.URL.Query().Get("startIndex"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	httpClient := collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	})
	fixedNow := time.Date(2025, 2, 15, 12, 0, 0, 0, time.UTC)
	col := nvd.New(httpClient, nvd.Config{
		BaseURL:        srv.URL,
		ResultsPerPage: 2,
		Now:            func() time.Time { return fixedNow },
	})

	since := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Since: since,
		Until: fixedNow,
	})
	require.NoError(t, err)
	require.Len(t, advisories, 4)

	// Verify 2 paginated requests with no apiKey header in zero-key mode.
	require.Len(t, requests, 2)
	assert.Equal(t, "", requests[0].Header.Get("apiKey"))
	assert.Equal(t, "2025-02-01T00:00:00.000Z", requests[0].URL.Query().Get("lastModStartDate"))
	assert.Equal(t, "2025-02-15T12:00:00.000Z", requests[0].URL.Query().Get("lastModEndDate"))
	assert.Equal(t, "0", requests[0].URL.Query().Get("startIndex"))
	assert.Equal(t, "2", requests[0].URL.Query().Get("resultsPerPage"))
	assert.Equal(t, "2", requests[1].URL.Query().Get("startIndex"))

	// Cursor must advance to max(lastModified) across all pages (2025-02-14T22:45:00.000Z from CVE-2025-12347).
	assert.Equal(t, "2025-02-14T22:45:00.000Z", nextCursor[nvd.CursorKeyLastModified])

	// 1) CVE-2025-12345: CVSS v3.1 Primary preferred over Secondary and v4.0; CPE ranges & escaped colon; CWEs filtered.
	adv1 := advisories[0]
	assert.Equal(t, "CVE-2025-12345", adv1.ExternalID)
	assert.Equal(t, "US", adv1.Region)
	assert.Equal(t, []string{"CVE-2025-12345"}, adv1.CVEIDs)
	assert.Equal(t, "CRITICAL", adv1.Severity)
	require.NotNil(t, adv1.CVSSScore)
	assert.InDelta(t, 9.8, *adv1.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", adv1.CVSSVector)
	assert.Equal(t, []string{"CWE-121", "CWE-787"}, adv1.CWEs)
	assert.Contains(t, adv1.Summary, "stack-based buffer overflow")
	assert.Contains(t, adv1.ContentMarkdown, "# CVE-2025-12345")
	assert.Contains(t, adv1.ContentMarkdown, "9.8")
	assert.Equal(t, "https://nvd.nist.gov/vuln/detail/CVE-2025-12345", adv1.SourceURL)
	assert.True(t, json.Valid(adv1.RawPayload))

	// Only vulnerable == true CPEs included (2 of 3); escaped colon unescaped in product_norm.
	require.Len(t, adv1.AffectedPackages, 2)
	assert.Equal(t, "example_corp", adv1.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "edge_gateway", adv1.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "2.0.0", adv1.AffectedPackages[0].VersionStart)
	assert.True(t, adv1.AffectedPackages[0].VersionStartInclusive)
	assert.Equal(t, "2.4.1", adv1.AffectedPackages[0].VersionEnd)
	assert.False(t, adv1.AffectedPackages[0].VersionEndInclusive)
	assert.Equal(t, domain.VersionSchemeSemver, adv1.AffectedPackages[0].VersionScheme)

	assert.Equal(t, "example_corp", adv1.AffectedPackages[1].VendorNorm)
	assert.Equal(t, "gateway:os", adv1.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "1.0.0", adv1.AffectedPackages[1].VersionStart)
	assert.False(t, adv1.AffectedPackages[1].VersionStartInclusive)
	assert.Equal(t, "1.9.5", adv1.AffectedPackages[1].VersionEnd)
	assert.True(t, adv1.AffectedPackages[1].VersionEndInclusive)

	require.Len(t, adv1.References, 2)
	assert.Equal(t, "https://security.example.com/advisories/2025-001", adv1.References[0].URL)
	assert.Equal(t, "patch", adv1.References[0].RefType)

	// 2) CVE-2025-12346: CVSS v3.0 fallback + exact CPE version (3.5.0).
	adv2 := advisories[1]
	assert.Equal(t, "CVE-2025-12346", adv2.ExternalID)
	assert.Equal(t, "MEDIUM", adv2.Severity)
	require.NotNil(t, adv2.CVSSScore)
	assert.InDelta(t, 6.5, *adv2.CVSSScore, 0.001)
	require.Len(t, adv2.AffectedPackages, 1)
	assert.Equal(t, "acme", adv2.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "portal", adv2.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "3.5.0", adv2.AffectedPackages[0].VersionStart)
	assert.Equal(t, "3.5.0", adv2.AffectedPackages[0].VersionEnd)
	assert.True(t, adv2.AffectedPackages[0].VersionStartInclusive)
	assert.True(t, adv2.AffectedPackages[0].VersionEndInclusive)
	assert.Equal(t, domain.VersionSchemeExact, adv2.AffectedPackages[0].VersionScheme)

	// 3) CVE-2025-12347: CVSS v4.0 fallback.
	adv3 := advisories[2]
	assert.Equal(t, "CVE-2025-12347", adv3.ExternalID)
	assert.Equal(t, "CRITICAL", adv3.Severity)
	require.NotNil(t, adv3.CVSSScore)
	assert.InDelta(t, 9.2, *adv3.CVSSScore, 0.001)
	assert.Contains(t, adv3.CVSSVector, "CVSS:4.0/")

	// 4) CVE-2019-99999: CVSS v2.0 fallback + NVD-CWE-Other filtered out.
	adv4 := advisories[3]
	assert.Equal(t, "CVE-2019-99999", adv4.ExternalID)
	assert.Equal(t, "MEDIUM", adv4.Severity)
	require.NotNil(t, adv4.CVSSScore)
	assert.InDelta(t, 5.0, *adv4.CVSSScore, 0.001)
	assert.Equal(t, "AV:N/AC:L/Au:N/C:N/I:N/A:P", adv4.CVSSVector)
	assert.Empty(t, adv4.CWEs)

	// Verify collector.ToIngestInput conversion produces valid IngestAdvisoryInput.
	srcID := uuid.New()
	in := collector.ToIngestInput(srcID, "nvd", adv1)
	assert.Equal(t, "CVE-2025-12345", in.ExternalID)
	assert.Equal(t, domain.SeverityCritical, in.Severity)
	assert.Equal(t, domain.SubmittedByCollector, in.SubmittedByType)
	assert.NotEmpty(t, ingest.ComputeContentHash(in))
}

func TestNVDCollector_WindowChunkingAndAPIKeyHeader(t *testing.T) {
	t.Setenv(nvd.EnvAPIKey, "env-api-key-123")

	type seenWindow struct {
		start  string
		end    string
		apiKey string
	}
	var (
		mu      sync.Mutex
		windows []seenWindow
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		callNum := len(windows) + 1
		windows = append(windows, seenWindow{
			start:  r.URL.Query().Get("lastModStartDate"),
			end:    r.URL.Query().Get("lastModEndDate"),
			apiKey: r.Header.Get("apiKey"),
		})
		mu.Unlock()

		// Emit a boundary duplicate CVE across chunks 1 and 2 to verify deduplication.
		resp := map[string]any{
			"resultsPerPage": 1,
			"startIndex":     0,
			"totalResults":   1,
			"vulnerabilities": []map[string]any{
				{
					"cve": map[string]any{
						"id":           "CVE-2024-000" + strconv.Itoa(min(callNum, 2)),
						"published":    "2024-06-01T00:00:00.000",
						"lastModified": "2024-06-0" + strconv.Itoa(callNum) + "T00:00:00.000",
						"descriptions": []map[string]string{{"lang": "en", "value": "Chunked description " + strconv.Itoa(callNum)}},
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	col := nvd.New(nil, nvd.Config{
		BaseURL: srv.URL,
	})

	// 250-day span must automatically split into 3 chunks: 120d + 120d + 10d.
	from := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(250 * 24 * time.Hour)

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Since:      from,
		Until:      to,
		IsBackfill: true,
		// Existing live cursor from 2025 must NOT be rewound by a 2024 historical backfill.
		Cursor: map[string]any{
			nvd.CursorKeyLastModified: "2025-02-10T00:00:00.000Z",
		},
	})
	require.NoError(t, err)

	require.Len(t, windows, 3)
	for _, w := range windows {
		assert.Equal(t, "env-api-key-123", w.apiKey, "NVD_API_KEY env var must be sent in apiKey header")
		s, err1 := time.Parse("2006-01-02T15:04:05.000Z", w.start)
		e, err2 := time.Parse("2006-01-02T15:04:05.000Z", w.end)
		require.NoError(t, err1)
		require.NoError(t, err2)
		assert.LessOrEqual(t, e.Sub(s), 120*24*time.Hour, "every NVD chunk must respect 120-day max window")
	}
	assert.Equal(t, windows[0].end, windows[1].start)
	assert.Equal(t, windows[1].end, windows[2].start)

	// Chunk 2 and Chunk 3 both returned CVE-2024-0002; deduplication keeps the newer chunk 3 version.
	require.Len(t, advisories, 2)
	assert.Equal(t, "CVE-2024-0001", advisories[0].ExternalID)
	assert.Equal(t, "CVE-2024-0002", advisories[1].ExternalID)
	assert.Equal(t, "Chunked description 3", advisories[1].Summary)

	// Cursor preserved without rewinding.
	assert.Equal(t, "2025-02-10T00:00:00.000Z", nextCursor[nvd.CursorKeyLastModified])
}

func TestNVDCollector_IncrementalCursorAndErrorHandling(t *testing.T) {
	t.Setenv(nvd.EnvAPIKey, "")

	var seenStart string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenStart = r.URL.Query().Get("lastModStartDate")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	now := time.Date(2025, 2, 16, 0, 0, 0, 0, time.UTC)
	col := nvd.New(nil, nvd.Config{
		BaseURL: srv.URL,
		Now:     func() time.Time { return now },
	})

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: map[string]any{
			nvd.CursorKeyLastModified: "2025-02-14T22:45:00.000Z",
		},
	})
	require.NoError(t, err)
	assert.Empty(t, advisories)
	assert.Equal(t, "2025-02-14T22:45:00.000Z", seenStart)
	assert.Equal(t, "2025-02-16T00:00:00.000Z", nextCursor[nvd.CursorKeyLastModified])

	// HTTP 403 error propagation.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Invalid API key"}`))
	}))
	defer errSrv.Close()

	errCol := nvd.New(collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		MaxRetries: -1,
	}), nvd.Config{BaseURL: errSrv.URL})

	_, _, err = errCol.Fetch(context.Background(), collector.FetchRequest{})
	require.Error(t, err)
	var statusErr *collector.HTTPStatusError
	assert.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusForbidden, statusErr.StatusCode)
}
