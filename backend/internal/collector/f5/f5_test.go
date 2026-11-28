package f5_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/f5"
	"github.com/ChangChunCheng/secra/internal/domain"
)

func mustReadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func newTestHTTPClient() *collector.RateLimitedHTTPClient {
	return collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
		Timeout:     5 * time.Second,
		MaxRetries:  0,
		BaseBackoff: 5 * time.Millisecond,
		MaxBackoff:  20 * time.Millisecond,
	})
}

func TestF5Collector_FeedKArticleParsingAndFaultIsolation(t *testing.T) {
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manage/s/rss/security-advisories":
			w.Header().Set("Content-Type", "application/rss+xml")
			body := strings.ReplaceAll(string(mustReadFixture(t, "feed.xml")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/manage/s/article/K000138542":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(mustReadFixture(t, "K000138542.html"))
		case "/manage/s/article/K000141005":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(mustReadFixture(t, "K000141005.html"))
		case "/manage/s/article/K000139900":
			// Simulate upstream detail failure for fault-isolated fallback verification.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("service unavailable"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col := f5.New(newTestHTTPClient(), f5.Config{
		FeedURL: srv.URL + "/manage/s/rss/security-advisories",
	})

	assert.Equal(t, "f5", col.Slug())
	meta := col.Metadata()
	assert.Equal(t, "GLOBAL", meta.Region)
	assert.Equal(t, 10, meta.DefaultPriority)
	assert.Equal(t, "vendor", meta.Category)
	assert.Equal(t, "rss", meta.Protocol)

	advs, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 3)

	// 1. K000138542: BIG-IP multi-branch table + CVSS 9.8 + multiple CVEs + Mitigation.
	adv1 := advs[0]
	assert.Equal(t, "K000138542", adv1.ExternalID)
	assert.Equal(t, "GLOBAL", adv1.Region)
	assert.Equal(t, "CRITICAL", adv1.Severity)
	require.NotNil(t, adv1.CVSSScore)
	assert.InDelta(t, 9.8, *adv1.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", adv1.CVSSVector)
	assert.Equal(t, []string{"CVE-2026-46747", "CVE-2026-46748"}, adv1.CVEIDs)
	assert.Equal(t, []string{"CWE-287"}, adv1.CWEs)
	assert.Contains(t, adv1.Remediation, "Block Configuration utility access")

	// 3 vulnerable rows (BIG-IP 17.x, BIG-IP 16.x inherited rowspan, BIG-IP LTM 15.x); BIG-IQ "None" excluded.
	require.Len(t, adv1.AffectedPackages, 3)
	for _, pkg := range adv1.AffectedPackages {
		assert.Equal(t, "f5", pkg.VendorNorm)
		assert.Equal(t, domain.VersionSchemeVendor, pkg.VersionScheme)
	}
	assert.Equal(t, "big-ip", adv1.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "16.1.0", adv1.AffectedPackages[0].VersionStart)
	assert.Equal(t, "16.1.4", adv1.AffectedPackages[0].VersionEnd)
	assert.Equal(t, "16.1.5", adv1.AffectedPackages[0].FixedVersion)

	assert.Equal(t, "big-ip", adv1.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "17.1.0", adv1.AffectedPackages[1].VersionStart)
	assert.Equal(t, "17.1.1", adv1.AffectedPackages[1].VersionEnd)
	assert.Equal(t, "17.1.2", adv1.AffectedPackages[1].FixedVersion)

	assert.Equal(t, "big-ip_ltm", adv1.AffectedPackages[2].ProductNorm)
	assert.Equal(t, "15.1.0", adv1.AffectedPackages[2].VersionStart)
	assert.Equal(t, "15.1.10", adv1.AffectedPackages[2].VersionEnd)
	assert.Equal(t, "15.1.10.4", adv1.AffectedPackages[2].FixedVersion)

	// 2. K000141005: Pre-CVE NGINX Plus & NGINX Open Source advisory.
	adv2 := advs[1]
	assert.Equal(t, "K000141005", adv2.ExternalID)
	assert.Empty(t, adv2.CVEIDs, "Pre-CVE F5 K-article should have empty CVEIDs")
	assert.Equal(t, "HIGH", adv2.Severity)
	require.NotNil(t, adv2.CVSSScore)
	assert.InDelta(t, 7.5, *adv2.CVSSScore, 0.001)
	require.Len(t, adv2.AffectedPackages, 2)
	assert.Equal(t, "nginx_open_source", adv2.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "1.25.0", adv2.AffectedPackages[0].VersionStart)
	assert.Equal(t, "1.25.4", adv2.AffectedPackages[0].VersionEnd)
	assert.Equal(t, "1.25.5", adv2.AffectedPackages[0].FixedVersion)

	assert.Equal(t, "nginx_plus", adv2.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "R31", adv2.AffectedPackages[1].VersionStart)
	assert.Equal(t, "R31 P1", adv2.AffectedPackages[1].VersionEnd)
	assert.Equal(t, "R31 P2", adv2.AffectedPackages[1].FixedVersion)
	assert.Contains(t, adv2.Remediation, "disable HTTP/3")

	// 3. K000139900: Detail page returned HTTP 503 -> fault-isolated fallback to RSS item.
	adv3 := advs[2]
	assert.Equal(t, "K000139900", adv3.ExternalID)
	assert.Equal(t, []string{"CVE-2026-48100"}, adv3.CVEIDs)
	assert.Contains(t, adv3.Tags, "detail-fetch-fallback")
	assert.Contains(t, adv3.Summary, "BIG-IQ REST API")

	// Re-fetching with cursor skips already-ingested K-articles.
	second, _, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: nextCursor,
	})
	require.NoError(t, err)
	assert.Empty(t, second)
}

func TestF5Collector_JSONFeedAndSinceFilter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[
				{"article_id":"K000150001","title":"K000150001: BIG-IP New Advisory CVE-2026-55001","url":"/k/K000150001","summary":"New issue","published":"2026-04-10T12:00:00Z"},
				{"article_id":"K000150000","title":"K000150000: Old Advisory","url":"/k/K000150000","summary":"Old issue","published":"2026-01-01T00:00:00Z"}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	col := f5.New(newTestHTTPClient(), f5.Config{
		FeedURL:         srv.URL + "/feed.json",
		SkipDetailFetch: true,
	})

	advs, _, err := col.Fetch(context.Background(), collector.FetchRequest{
		Since: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
	})
	require.NoError(t, err)
	require.Len(t, advs, 1)
	assert.Equal(t, "K000150001", advs[0].ExternalID)
	assert.Equal(t, []string{"CVE-2026-55001"}, advs[0].CVEIDs)
}
