package fortinet_test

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
	"github.com/ChangChunCheng/secra/internal/collector/fortinet"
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

func TestFortinetCollector_RSSDetailAndFaultIsolatedFallback(t *testing.T) {
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fortiguard/rss/ir.xml":
			w.Header().Set("Content-Type", "application/rss+xml")
			body := strings.ReplaceAll(string(mustReadFixture(t, "ir.xml")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/psirt/FG-IR-26-042":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(mustReadFixture(t, "fg-ir-26-042.html"))
		case "/psirt/FG-IR-26-099":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(mustReadFixture(t, "fg-ir-26-099.html"))
		case "/psirt/FG-IR-26-011":
			// Simulate upstream detail page outage to verify fault-isolated fallback.
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal error"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col := fortinet.New(newTestHTTPClient(), fortinet.Config{
		FeedURL: srv.URL + "/fortiguard/rss/ir.xml",
	})

	assert.Equal(t, "fortinet", col.Slug())
	meta := col.Metadata()
	assert.Equal(t, "GLOBAL", meta.Region)
	assert.Equal(t, 10, meta.DefaultPriority)
	assert.Equal(t, "vendor", meta.Category)
	assert.Equal(t, "rss", meta.Protocol)

	advs, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 3)

	// 1. FG-IR-26-042: Full detail parse with CVSS, multiple CVEs, affected/fixed FortiOS & FortiProxy table.
	adv1 := advs[0]
	assert.Equal(t, "FG-IR-26-042", adv1.ExternalID)
	assert.Equal(t, "GLOBAL", adv1.Region)
	assert.Equal(t, "CRITICAL", adv1.Severity)
	require.NotNil(t, adv1.CVSSScore)
	assert.InDelta(t, 9.8, *adv1.CVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", adv1.CVSSVector)
	assert.Equal(t, []string{"CVE-2026-21762", "CVE-2026-21763"}, adv1.CVEIDs)
	assert.Equal(t, []string{"CWE-787"}, adv1.CWEs)
	assert.Contains(t, adv1.Remediation, "Disable SSL VPN")

	// Table has 3 affected rows (FortiOS 7.4, FortiOS 7.2, FortiProxy 7.4) and skips "Not affected" FortiOS 7.6.
	require.Len(t, adv1.AffectedPackages, 3)
	for _, pkg := range adv1.AffectedPackages {
		assert.Equal(t, "fortinet", pkg.VendorNorm)
		assert.Equal(t, domain.VersionSchemeVendor, pkg.VersionScheme)
		assert.True(t, pkg.VersionStartInclusive)
		assert.True(t, pkg.VersionEndInclusive)
	}
	assert.Equal(t, "fortios", adv1.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "7.2.0", adv1.AffectedPackages[0].VersionStart)
	assert.Equal(t, "7.2.7", adv1.AffectedPackages[0].VersionEnd)
	assert.Equal(t, "7.2.8", adv1.AffectedPackages[0].FixedVersion)

	assert.Equal(t, "fortios", adv1.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "7.4.0", adv1.AffectedPackages[1].VersionStart)
	assert.Equal(t, "7.4.3", adv1.AffectedPackages[1].VersionEnd)
	assert.Equal(t, "7.4.4", adv1.AffectedPackages[1].FixedVersion)

	assert.Equal(t, "fortiproxy", adv1.AffectedPackages[2].ProductNorm)
	assert.Equal(t, "7.4.0", adv1.AffectedPackages[2].VersionStart)
	assert.Equal(t, "7.4.2", adv1.AffectedPackages[2].VersionEnd)
	assert.Equal(t, "7.4.3", adv1.AffectedPackages[2].FixedVersion)

	// 2. FG-IR-26-099: Pre-CVE advisory (0 CVEs) with prose list extraction for FortiGate.
	adv2 := advs[1]
	assert.Equal(t, "FG-IR-26-099", adv2.ExternalID)
	assert.Empty(t, adv2.CVEIDs)
	assert.Equal(t, "HIGH", adv2.Severity)
	require.NotNil(t, adv2.CVSSScore)
	assert.InDelta(t, 8.1, *adv2.CVSSScore, 0.001)
	require.Len(t, adv2.AffectedPackages, 1)
	assert.Equal(t, "fortinet", adv2.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "fortigate", adv2.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "7.4.0", adv2.AffectedPackages[0].VersionStart)
	assert.Equal(t, "7.4.2", adv2.AffectedPackages[0].VersionEnd)
	assert.Equal(t, "7.4.3", adv2.AffectedPackages[0].FixedVersion)
	assert.Contains(t, adv2.Remediation, "local-in policies")

	// 3. FG-IR-26-011: Detail page returned HTTP 500 -> fault-isolated fallback to RSS item.
	adv3 := advs[2]
	assert.Equal(t, "FG-IR-26-011", adv3.ExternalID)
	assert.Equal(t, []string{"CVE-2026-29011"}, adv3.CVEIDs)
	assert.Contains(t, adv3.Tags, "detail-fetch-fallback")
	assert.Contains(t, adv3.Summary, "FortiManager")

	// Re-fetching with cursor skips already-ingested advisories.
	second, _, err := col.Fetch(context.Background(), collector.FetchRequest{
		Cursor: nextCursor,
	})
	require.NoError(t, err)
	assert.Empty(t, second)
}
