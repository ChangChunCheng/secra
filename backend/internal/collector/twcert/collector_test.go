package twcert_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/twcert"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func newFastTestHTTPClient() *collector.RateLimitedHTTPClient {
	return collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		MaxRetries:  -1,
		BaseBackoff: time.Millisecond,
		MaxBackoff:  5 * time.Millisecond,
	})
}

func TestMetadataAndDefaultRateLimit(t *testing.T) {
	col := twcert.New(twcert.Config{})
	assert.Equal(t, "twcert", col.Slug())

	meta := col.Metadata()
	assert.Equal(t, "twcert", meta.Slug)
	assert.Equal(t, "TW", meta.Region)
	assert.Equal(t, "cert", meta.Category)
	assert.Equal(t, "rss", meta.Protocol)
	assert.Equal(t, 30, meta.DefaultPriority)
	assert.NoError(t, collector.ValidateCronSchedule(meta.DefaultCron))

	assert.Equal(t, 1, twcert.DefaultRateLimit.Requests)
	assert.Equal(t, 2*time.Second, twcert.DefaultRateLimit.Window)
}

func TestFetchRSSWithEnrichedHTMLPreCVEAndFaultIsolation(t *testing.T) {
	rssBody := loadFixture(t, "tvn_rss.xml")
	multiCVEHTML := loadFixture(t, "detail_multicve.html")
	preCVEHTML := loadFixture(t, "detail_precve.html")
	malformedHTML := loadFixture(t, "detail_malformed.html")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tw/rss-132-1.xml":
			w.Header().Set("Content-Type", "application/rss+xml; charset=UTF-8")
			_, _ = w.Write(rssBody)
		case "/tw/cp-132-8421-ab123-1.html":
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			_, _ = w.Write(multiCVEHTML)
		case "/tw/cp-132-8422-cd456-1.html":
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			_, _ = w.Write(preCVEHTML)
		case "/tw/cp-132-8423-err500-1.html":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream database error"))
		case "/tw/cp-132-8424-broken-1.html":
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			_, _ = w.Write(malformedHTML)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	col := twcert.New(twcert.Config{
		FeedURL:    srv.URL + "/tw/rss-132-1.xml",
		HTTPClient: newFastTestHTTPClient(),
		Logger:     logger,
	})

	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	// All 4 items must succeed despite HTTP 500 on item 3 and malformed HTML on item 4!
	require.Len(t, advisories, 4)

	// 1. Multi-CVE Traditional Chinese enriched advisory.
	adv0 := advisories[0]
	assert.Equal(t, "TVN-202501001", adv0.ExternalID)
	assert.Equal(t, "TW", adv0.Region)
	assert.True(t, utf8.ValidString(adv0.Title))
	assert.Contains(t, adv0.Title, "FormosaNet SecureGate")
	assert.Contains(t, adv0.Summary, "遠端程式碼執行")
	assert.Equal(t, []string{"CVE-2025-30001", "CVE-2025-30002"}, adv0.CVEIDs)
	assert.Equal(t, []string{"CWE-78"}, adv0.CWEs)
	assert.Equal(t, "CRITICAL", adv0.Severity)
	require.NotNil(t, adv0.CVSSScore)
	assert.InDelta(t, 9.8, *adv0.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", adv0.CVSSVector)
	assert.Contains(t, adv0.Remediation, "4.5.2")
	assert.Contains(t, adv0.ContentMarkdown, "## 漏洞說明")
	assert.NotContains(t, adv0.ContentMarkdown, "analytics noise")
	assert.NotContains(t, adv0.ContentMarkdown, "Copyright TWCERT/CC")
	assert.Contains(t, adv0.Tags, "lang:zh-TW")
	assert.Contains(t, adv0.Tags, "tvn")
	// 2025-05-15 14:30:00 +0800 -> 2025-05-15T06:30:00Z
	assert.Equal(t, time.Date(2025, 5, 15, 6, 30, 0, 0, time.UTC), adv0.PublishedAt)
	assert.True(t, json.Valid(adv0.RawPayload))

	require.Len(t, adv0.AffectedPackages, 2)
	assert.Equal(t, "formosanet", adv0.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "securegate", adv0.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "4.5.2", adv0.AffectedPackages[0].VersionEnd)
	assert.False(t, adv0.AffectedPackages[0].VersionEndInclusive)
	assert.Equal(t, "4.5.2", adv0.AffectedPackages[0].FixedVersion)

	assert.Equal(t, "formosanet", adv0.AffectedPackages[1].VendorNorm)
	assert.Equal(t, "mailrelay", adv0.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "2.1.0", adv0.AffectedPackages[1].VersionEnd)
	assert.False(t, adv0.AffectedPackages[1].VersionEndInclusive)

	require.GreaterOrEqual(t, len(adv0.References), 3)

	// 2. Pre-CVE Traditional Chinese zero-day advisory (no CVE ID published yet).
	adv1 := advisories[1]
	assert.Equal(t, "TVN-202501002", adv1.ExternalID)
	assert.Equal(t, "TW", adv1.Region)
	assert.Empty(t, adv1.CVEIDs)
	assert.False(t, adv1.ExtractCVEs)
	assert.Equal(t, "HIGH", adv1.Severity)
	assert.Contains(t, adv1.ContentMarkdown, "Pre-CVE Advisory")
	assert.Contains(t, adv1.Remediation, "限制控制網路存取來源 IP")
	require.Len(t, adv1.AffectedPackages, 1)
	assert.Equal(t, "taitech", adv1.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "smartplc", adv1.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "3.0.1", adv1.AffectedPackages[0].VersionEnd)
	assert.True(t, adv1.AffectedPackages[0].VersionEndInclusive)

	// 3. HTTP 500 detail page -> isolated fallback to RSS summary + canonical link slug ExternalID.
	adv2 := advisories[2]
	assert.Equal(t, "twcert-cp-132-8423-err500-1", adv2.ExternalID)
	assert.Equal(t, "TW", adv2.Region)
	assert.Equal(t, []string{"CVE-2025-30099"}, adv2.CVEIDs)
	assert.Contains(t, adv2.Summary, "SQL 注入漏洞")
	assert.Contains(t, adv2.ContentMarkdown, "已自動回退使用 RSS 摘要資訊")
	var raw2 map[string]any
	require.NoError(t, json.Unmarshal(adv2.RawPayload, &raw2))
	assert.Equal(t, "fallback", raw2["detail_status"])
	assert.Contains(t, raw2["detail_warning"], "HTTP 500")

	// 4. Malformed/truncated HTML detail page -> isolated fallback to RSS summary.
	adv3 := advisories[3]
	assert.Equal(t, "TVN-202501004", adv3.ExternalID)
	assert.Equal(t, []string{"CVE-2025-30104"}, adv3.CVEIDs)
	assert.Contains(t, adv3.Summary, "路徑遍歷弱點")
	var raw3 map[string]any
	require.NoError(t, json.Unmarshal(adv3.RawPayload, &raw3))
	assert.Equal(t, "fallback", raw3["detail_status"])
	assert.Contains(t, raw3["detail_warning"], "malformed HTML")

	// Warnings logged cleanly without failing Fetch.
	assert.Contains(t, logBuf.String(), "falling back to RSS item")

	// Cursor advances to newest item timestamp (2025-05-15T06:30:00Z).
	assert.Equal(t, "2025-05-15T06:30:00Z", nextCursor[twcert.CursorKeyLastPublishedAt])

	// Verify compatibility with ingest pipeline helpers.
	in := collector.ToIngestInput(uuid.New(), twcert.Slug, adv1)
	assert.Empty(t, in.CVEIDs)
	assert.Equal(t, domain.SeverityHigh, in.Severity)
	assert.Equal(t, ingest.ComputeContentHash(in), ingest.ComputeContentHash(in))
}

func TestFetchDetailTimeoutFaultIsolation(t *testing.T) {
	rss := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>TWCERT</title>
  <item>
    <title>TVN-202502001｜緩慢頁面測試（CVE-2025-40001）</title>
    <link>/slow</link>
    <description>逾時回退測試摘要</description>
    <pubDate>Fri, 16 May 2025 10:00:00 +0800</pubDate>
  </item>
  <item>
    <title>TVN-202502002｜正常頁面測試</title>
    <link>/fast</link>
    <description>正常頁面摘要</description>
    <pubDate>Fri, 16 May 2025 09:00:00 +0800</pubDate>
  </item>
</channel></rss>`

	fastHTML := loadFixture(t, "detail_precve.html")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rss":
			_, _ = w.Write([]byte(rss))
		case "/slow":
			select {
			case <-time.After(500 * time.Millisecond):
				_, _ = w.Write(fastHTML)
			case <-r.Context().Done():
				return
			}
		case "/fast":
			_, _ = w.Write(fastHTML)
		}
	}))
	defer srv.Close()

	col := twcert.New(twcert.Config{
		FeedURL:       srv.URL + "/rss",
		DetailTimeout: 50 * time.Millisecond,
		HTTPClient:    newFastTestHTTPClient(),
	})

	advisories, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advisories, 2)

	// Slow item fell back cleanly instead of failing Fetch.
	var raw0 map[string]any
	require.NoError(t, json.Unmarshal(advisories[0].RawPayload, &raw0))
	assert.Equal(t, "fallback", raw0["detail_status"])
	assert.Equal(t, []string{"CVE-2025-40001"}, advisories[0].CVEIDs)

	// Fast item still succeeded and was enriched.
	var raw1 map[string]any
	require.NoError(t, json.Unmarshal(advisories[1].RawPayload, &raw1))
	assert.Equal(t, "enriched", raw1["detail_status"])
}

func TestFetchIncrementalCursor(t *testing.T) {
	rssBody := loadFixture(t, "tvn_rss.xml")
	multiCVEHTML := loadFixture(t, "detail_multicve.html")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tw/rss-132-1.xml":
			_, _ = w.Write(rssBody)
		case "/tw/cp-132-8421-ab123-1.html":
			_, _ = w.Write(multiCVEHTML)
		default:
			t.Errorf("should not have fetched older detail page %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	col := twcert.New(twcert.Config{
		FeedURL:    srv.URL + "/tw/rss-132-1.xml",
		HTTPClient: newFastTestHTTPClient(),
	})

	// Cursor at 2025-05-14T02:00:00Z (== TVN-202501002 published 2025-05-14 10:00:00 +0800)
	// should only fetch & return TVN-202501001 (2025-05-15T06:30:00Z).
	advisories, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: map[string]any{
			twcert.CursorKeyLastPublishedAt: "2025-05-14T02:00:00Z",
		},
	})
	require.NoError(t, err)
	require.Len(t, advisories, 1)
	assert.Equal(t, "TVN-202501001", advisories[0].ExternalID)
	assert.Equal(t, "2025-05-15T06:30:00Z", nextCursor[twcert.CursorKeyLastPublishedAt])
}
