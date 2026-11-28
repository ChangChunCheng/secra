package jvn_test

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
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/jvn"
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
	col := jvn.New(jvn.Config{})
	assert.Equal(t, "jvn", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "jvn", meta.Slug)
	assert.Equal(t, "JP", meta.Region)
	assert.Equal(t, "cert", meta.Category)
	assert.Equal(t, "jvn_api", meta.Protocol)
	assert.Equal(t, 30, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))
}

func TestFetchPaginatedJapaneseUTF8AndPreCVE(t *testing.T) {
	page1 := loadFixture(t, "overview_page1.xml")
	page2 := loadFixture(t, "overview_page2.xml")

	var (
		mu       sync.Mutex
		requests []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.RequestURI())
		mu.Unlock()

		q := r.URL.Query()
		assert.Equal(t, "getVulnOverviewList", q.Get("method"))
		assert.Equal(t, "hnd", q.Get("feed"))
		assert.Equal(t, "m", q.Get("rangeDatePublished"))
		assert.Equal(t, "n", q.Get("rangeDateFirstPublished"))

		w.Header().Set("Content-Type", "application/rdf+xml; charset=UTF-8")
		switch q.Get("startItem") {
		case "", "1":
			_, _ = w.Write(page1)
		case "3":
			_, _ = w.Write(page2)
		default:
			t.Fatalf("unexpected startItem=%q", q.Get("startItem"))
		}
	}))
	defer srv.Close()

	col := jvn.New(jvn.Config{
		BaseURL:      srv.URL,
		MaxCountItem: 2,
		HTTPClient:   newTestHTTPClient(),
	})

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advisories, 3)
	assert.Len(t, requests, 2)

	// Item 0: Multi-CVE Japanese JVNDB entry with CVSS 3.1 > 2.0 selection & 2 CPEs.
	adv0 := advisories[0]
	assert.Equal(t, "JVNDB-2025-001234", adv0.ExternalID)
	assert.Equal(t, "JP", adv0.Region)
	assert.True(t, utf8.ValidString(adv0.Title))
	assert.Contains(t, adv0.Title, "株式会社サンプル製 Enterprise Portal")
	assert.Contains(t, adv0.Summary, "クロスサイトスクリプティング")
	assert.Contains(t, adv0.ContentMarkdown, "## 概要")
	assert.Contains(t, adv0.ContentMarkdown, "## 影響を受けるシステム")
	assert.Equal(t, []string{"CVE-2025-20001", "CVE-2025-20002"}, adv0.CVEIDs)
	assert.Equal(t, []string{"CWE-79"}, adv0.CWEs)
	assert.Equal(t, "HIGH", adv0.Severity)
	require.NotNil(t, adv0.CVSSScore)
	assert.InDelta(t, 8.8, *adv0.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", adv0.CVSSVector)
	assert.Contains(t, adv0.Tags, "lang:ja")
	assert.Contains(t, adv0.Tags, "JVN#12345678")
	// 2025-05-10T14:00:00+09:00 -> 2025-05-10T05:00:00Z
	assert.Equal(t, time.Date(2025, 5, 10, 5, 0, 0, 0, time.UTC), adv0.PublishedAt)
	// 2025-05-14T18:30:00+09:00 -> 2025-05-14T09:30:00Z
	assert.Equal(t, time.Date(2025, 5, 14, 9, 30, 0, 0, time.UTC), adv0.UpdatedAt)
	assert.True(t, json.Valid(adv0.RawPayload))

	require.Len(t, adv0.AffectedPackages, 2)
	assert.Equal(t, "sample corp", adv0.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "enterprise portal", adv0.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "cpe:/a:sample_corp:enterprise_portal", adv0.AffectedPackages[0].CPE)

	assert.Equal(t, "sample_corp", adv0.AffectedPackages[1].VendorNorm)
	assert.Equal(t, "enterprise_portal_agent", adv0.AffectedPackages[1].ProductNorm)
	assert.Equal(t, domain.VersionSchemeExact, adv0.AffectedPackages[1].VersionScheme)
	assert.Equal(t, "3.2.1", adv0.AffectedPackages[1].VersionStart)
	assert.Equal(t, "3.2.1", adv0.AffectedPackages[1].VersionEnd)

	// Item 1: Pre-CVE JVNVU# advisory (no CVE assigned yet).
	adv1 := advisories[1]
	assert.Equal(t, "JVNVU#98765432", adv1.ExternalID)
	assert.Equal(t, "JP", adv1.Region)
	assert.Empty(t, adv1.CVEIDs)
	assert.Contains(t, adv1.Title, "認証回避の脆弱性")
	assert.Contains(t, adv1.ContentMarkdown, "Pre-CVE Advisory")
	assert.Equal(t, "HIGH", adv1.Severity)
	require.NotNil(t, adv1.CVSSScore)
	assert.InDelta(t, 8.1, *adv1.CVSSScore, 0.001)

	// Item 2: Second page critical entry.
	adv2 := advisories[2]
	assert.Equal(t, "JVNDB-2025-001299", adv2.ExternalID)
	assert.Equal(t, []string{"CVE-2025-29999"}, adv2.CVEIDs)
	assert.Equal(t, "CRITICAL", adv2.Severity)
	require.NotNil(t, adv2.CVSSScore)
	assert.InDelta(t, 9.8, *adv2.CVSSScore, 0.001)
	require.Len(t, adv2.AffectedPackages, 1)
	assert.Equal(t, "5.0", adv2.AffectedPackages[0].VersionStart)

	// Max modified timestamp: 2025-05-15T11:30:00+09:00 -> 2025-05-15T02:30:00Z
	assert.Equal(t, "2025-05-15T02:30:00Z", nextCursor[jvn.CursorKeyLastModifiedAt])

	// Verify compatibility with ingest pipeline helpers.
	in := collector.ToIngestInput(uuid.New(), jvn.Slug, adv0)
	assert.Equal(t, domain.SeverityHigh, in.Severity)
	assert.Equal(t, ingest.ComputeContentHash(in), ingest.ComputeContentHash(in))
}

func TestFetchIncrementalCursorAndDateBounds(t *testing.T) {
	page1 := loadFixture(t, "overview_page1.xml")
	page2 := loadFixture(t, "overview_page2.xml")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		assert.Equal(t, "n", q.Get("rangeDatePublished"))
		assert.Equal(t, "n", q.Get("rangeDateFirstPublished"))
		// 2025-05-14T12:00:00Z in JST is 2025-05-14 21:00:00+09:00
		assert.Equal(t, "2025", q.Get("dateModStartY"))
		assert.Equal(t, "05", q.Get("dateModStartM"))
		assert.Equal(t, "14", q.Get("dateModStartD"))

		w.Header().Set("Content-Type", "application/rdf+xml; charset=UTF-8")
		switch q.Get("startItem") {
		case "", "1":
			_, _ = w.Write(page1)
		case "3":
			_, _ = w.Write(page2)
		}
	}))
	defer srv.Close()

	col := jvn.New(jvn.Config{
		BaseURL:      srv.URL,
		MaxCountItem: 2,
		HTTPClient:   newTestHTTPClient(),
	})

	// Cursor at 2025-05-14T12:00:00Z (== JVNVU#98765432 modified 2025-05-14T21:00:00+09:00)
	// should skip both page1 items and only return JVNDB-2025-001299 (2025-05-15T02:30:00Z).
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: map[string]any{
			jvn.CursorKeyLastModifiedAt: "2025-05-14T12:00:00Z",
		},
	})
	require.NoError(t, err)
	require.Len(t, advisories, 1)
	assert.Equal(t, "JVNDB-2025-001299", advisories[0].ExternalID)
	assert.Equal(t, "2025-05-15T02:30:00Z", nextCursor[jvn.CursorKeyLastModifiedAt])
}

func TestFetchMyJVNStatusError(t *testing.T) {
	errXML := loadFixture(t, "overview_error.xml")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rdf+xml; charset=UTF-8")
		_, _ = w.Write(errXML)
	}))
	defer srv.Close()

	col := jvn.New(jvn.Config{
		BaseURL:    srv.URL,
		HTTPClient: newTestHTTPClient(),
	})

	_, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ERR001")
}
