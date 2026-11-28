package cisco_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/cisco"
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
		MaxRetries:  1,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  50 * time.Millisecond,
	})
}

func TestCiscoCollector_ZeroKeyCSAFBundle(t *testing.T) {
	t.Setenv("CISCO_CLIENT_ID", "")
	t.Setenv("CISCO_CLIENT_SECRET", "")

	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/CiscoSecurityAdvisory/provider-metadata.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "provider-metadata.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/csaf-feed-tlp-white.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "rolie-feed.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-priv-esc-2026.json":
			_, _ = w.Write(mustReadFixture(t, "cisco-sa-iosxe-webui.json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col := cisco.New(newTestHTTPClient(), cisco.Config{
		FeedURL: srv.URL + "/CiscoSecurityAdvisory/provider-metadata.json",
	})

	assert.Equal(t, "cisco", col.Slug())
	meta := col.Metadata()
	assert.Equal(t, "GLOBAL", meta.Region)
	assert.Equal(t, 10, meta.DefaultPriority)
	assert.Equal(t, "vendor", meta.Category)
	assert.Equal(t, "csaf_2_0", meta.Protocol)

	advs, nextCursor, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 1)

	adv := advs[0]
	assert.Equal(t, "cisco-sa-iosxe-webui-priv-esc-2026", adv.ExternalID)
	assert.Equal(t, "GLOBAL", adv.Region)
	assert.Equal(t, "CRITICAL", adv.Severity)
	require.NotNil(t, adv.CVSSScore)
	assert.InDelta(t, 10.0, *adv.CVSSScore, 0.001)
	assert.Equal(t, []string{"CVE-2026-20198", "CVE-2026-20273"}, adv.CVEIDs)
	assert.Equal(t, []string{"CWE-287", "CWE-78"}, adv.CWEs)
	assert.Contains(t, adv.Remediation, "no ip http server")
	assert.Contains(t, adv.Tags, "cisco")

	require.Len(t, adv.AffectedPackages, 1)
	pkg := adv.AffectedPackages[0]
	assert.Equal(t, "cisco", pkg.VendorNorm)
	assert.Equal(t, "ios_xe", pkg.ProductNorm)
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:17.9.3:*:*:*:*:*:*:*", pkg.CPE)
	assert.Equal(t, "17.9.3", pkg.VersionStart)
	assert.Equal(t, "17.9.4a", pkg.FixedVersion)

	assert.NotEmpty(t, nextCursor["last_published_at"])
}

func TestCiscoCollector_OptionalOAuth2OpenVulnEnrichment(t *testing.T) {
	var baseURL string
	var oauthCalls atomic.Int32
	var openVulnCalls atomic.Int32
	var gotGrantType, gotClientID, gotBearer string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/CiscoSecurityAdvisory/provider-metadata.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "provider-metadata.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/csaf-feed-tlp-white.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "rolie-feed.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-priv-esc-2026.json":
			_, _ = w.Write(mustReadFixture(t, "cisco-sa-iosxe-webui.json"))
		case "/oauth2/default/v1/token":
			oauthCalls.Add(1)
			require.NoError(t, r.ParseForm())
			gotGrantType = r.FormValue("grant_type")
			gotClientID = r.FormValue("client_id")
			_, _ = w.Write([]byte(`{"access_token":"cisco-test-token-xyz","token_type":"Bearer","expires_in":3600}`))
		case "/security/advisories/v2/advisory/cisco-sa-iosxe-webui-priv-esc-2026":
			openVulnCalls.Add(1)
			gotBearer = r.Header.Get("Authorization")
			_, _ = w.Write(mustReadFixture(t, "openvuln-advisory.json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col := cisco.New(newTestHTTPClient(), cisco.Config{
		FeedURL:         srv.URL + "/CiscoSecurityAdvisory/provider-metadata.json",
		ClientID:        "test-cisco-client",
		ClientSecret:    "test-cisco-secret",
		OAuthTokenURL:   srv.URL + "/oauth2/default/v1/token",
		OpenVulnBaseURL: srv.URL + "/security/advisories/v2",
	})

	advs, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 1)

	assert.Equal(t, int32(1), oauthCalls.Load())
	assert.Equal(t, int32(1), openVulnCalls.Load())
	assert.Equal(t, "client_credentials", gotGrantType)
	assert.Equal(t, "test-cisco-client", gotClientID)
	assert.Equal(t, "Bearer cisco-test-token-xyz", gotBearer)

	adv := advs[0]
	// openVuln added CVE-2026-20299, bug IDs, and workaround details.
	assert.Equal(t, []string{"CVE-2026-20198", "CVE-2026-20273", "CVE-2026-20299"}, adv.CVEIDs)
	assert.Contains(t, adv.Tags, "cisco-openvuln")
	assert.Contains(t, adv.Tags, "cisco-bug:CSCwh87343")
	assert.Contains(t, adv.Tags, "cisco-bug:CSCwh87344")
	assert.Contains(t, adv.Remediation, "infrastructure ACLs")
}

func TestCiscoCollector_OpenVulnFailureFallsBackGracefully(t *testing.T) {
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/CiscoSecurityAdvisory/provider-metadata.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "provider-metadata.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/csaf-feed-tlp-white.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "rolie-feed.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-priv-esc-2026.json":
			_, _ = w.Write(mustReadFixture(t, "cisco-sa-iosxe-webui.json"))
		case "/oauth2/default/v1/token":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"upstream_down"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col := cisco.New(newTestHTTPClient(), cisco.Config{
		FeedURL:         srv.URL + "/CiscoSecurityAdvisory/provider-metadata.json",
		ClientID:        "test-cisco-client",
		ClientSecret:    "test-cisco-secret",
		OAuthTokenURL:   srv.URL + "/oauth2/default/v1/token",
		OpenVulnBaseURL: srv.URL + "/security/advisories/v2",
	})

	advs, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err, "CSAF ingestion must succeed even when optional openVuln OAuth2 fails")
	require.Len(t, advs, 1)
	assert.Equal(t, "cisco-sa-iosxe-webui-priv-esc-2026", advs[0].ExternalID)
	assert.Equal(t, []string{"CVE-2026-20198", "CVE-2026-20273"}, advs[0].CVEIDs)
}
