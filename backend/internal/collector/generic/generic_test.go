package generic_test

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
	"github.com/ChangChunCheng/secra/internal/collector/generic"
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
		MaxRetries:  1,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  50 * time.Millisecond,
	})
}

func TestParseCSAFDocument_MultiCVEAndProductTree(t *testing.T) {
	raw := mustReadFixture(t, "pan-sa-2026-0010.json")

	adv, err := generic.ParseCSAFDocument(raw, generic.CSAFParseOptions{
		Region: "US",
	})
	require.NoError(t, err)

	assert.Equal(t, "PAN-SA-2026-0010", adv.ExternalID)
	assert.Equal(t, "US", adv.Region)
	assert.Equal(t, "PAN-OS: Multiple Vulnerabilities in GlobalProtect Gateway", adv.Title)
	assert.Contains(t, adv.Summary, "unauthenticated OS command injection")
	assert.Contains(t, adv.ContentMarkdown, "## Technical Details")
	assert.NotContains(t, adv.ContentMarkdown, "Provided as-is.")
	assert.Equal(t, "https://security.paloaltonetworks.com/PAN-SA-2026-0010", adv.SourceURL)

	// Multi-CVE bundle extraction & highest CVSS score (v4.0 9.9 > v3.1 9.8 > 7.8).
	assert.Equal(t, []string{"CVE-2026-34001", "CVE-2026-34002"}, adv.CVEIDs)
	assert.Equal(t, []string{"CWE-269", "CWE-78"}, adv.CWEs)
	require.NotNil(t, adv.CVSSScore)
	assert.InDelta(t, 9.9, *adv.CVSSScore, 0.001)
	assert.Equal(t, "CRITICAL", adv.Severity)
	assert.True(t, strings.HasPrefix(adv.CVSSVector, "CVSS:4.0/"))

	// Timestamps.
	assert.Equal(t, time.Date(2026, 4, 8, 16, 0, 0, 0, time.UTC), adv.PublishedAt)
	assert.Equal(t, time.Date(2026, 4, 9, 18, 30, 0, 0, time.UTC), adv.UpdatedAt)

	// Remediations & References.
	assert.Contains(t, adv.Remediation, "Upgrade PAN-OS to 11.1.4 or later.")
	assert.Contains(t, adv.Remediation, "Restrict GlobalProtect management portal access")
	require.GreaterOrEqual(t, len(adv.References), 3)

	// Recursive product_tree extraction with CPE & PURL + fixed_version matching.
	require.Len(t, adv.AffectedPackages, 2)

	var gpPkg, panosPkg *collector.NormalizedAffectedPackage
	for i := range adv.AffectedPackages {
		p := &adv.AffectedPackages[i]
		switch p.ProductNorm {
		case "pan-os":
			panosPkg = p
		case "globalprotect-app":
			gpPkg = p
		}
	}

	require.NotNil(t, panosPkg)
	assert.Equal(t, "paloaltonetworks", panosPkg.VendorNorm)
	assert.Equal(t, "cpe:2.3:o:paloaltonetworks:pan-os:11.1.0:*:*:*:*:*:*:*", panosPkg.CPE)
	assert.Equal(t, "11.1.0", panosPkg.VersionStart)
	assert.True(t, panosPkg.VersionStartInclusive)
	assert.Equal(t, "11.1.4", panosPkg.VersionEnd)
	assert.False(t, panosPkg.VersionEndInclusive)
	assert.Equal(t, "11.1.4", panosPkg.FixedVersion)

	require.NotNil(t, gpPkg)
	assert.Equal(t, "paloaltonetworks", gpPkg.VendorNorm)
	assert.Equal(t, "pkg:generic/paloaltonetworks/globalprotect-app@6.2.1", gpPkg.PURL)
	assert.Equal(t, "generic", gpPkg.Ecosystem)
	assert.Equal(t, "6.2.1", gpPkg.VersionStart)
	assert.Equal(t, "6.2.3", gpPkg.FixedVersion)
}

func TestConfigDrivenRegistry_CSAF20AndRSSAndAtom(t *testing.T) {
	var baseURL string
	var gotCSAFAuth, gotRSSAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/csaf/provider-metadata.json":
			gotCSAFAuth = r.Header.Get("X-CSAF-Token")
			body := strings.ReplaceAll(string(mustReadFixture(t, "provider-metadata.json")), "{{BASE_URL}}", baseURL)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		case "/csaf/csaf-feed-tlp-white.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "rolie-feed.json")), "{{BASE_URL}}", baseURL)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		case "/csaf/pan-sa-2026-0010.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mustReadFixture(t, "pan-sa-2026-0010.json"))
		case "/csaf/pan-sa-2026-0005.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mustReadFixture(t, "pan-sa-2026-0005.json"))
		case "/feeds/custom.rss":
			gotRSSAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write(mustReadFixture(t, "sample-rss.xml"))
		case "/feeds/custom.atom":
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = w.Write(mustReadFixture(t, "sample-atom.xml"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	httpClient := newTestHTTPClient()
	reg := collector.NewRegistry()
	require.NoError(t, reg.RegisterFactory("csaf_2_0", generic.NewCSAFFactory(httpClient)))
	require.NoError(t, reg.RegisterFactory("rss", generic.NewRSSFactory(httpClient)))
	require.NoError(t, reg.RegisterFactory("atom", generic.NewRSSFactory(httpClient)))

	// 1. Config-driven custom CSAF 2.0 vendor via provider-metadata.json -> ROLIE -> CSAF docs.
	paloSource := &domain.Source{
		Slug:         "palo-alto-csaf",
		Name:         "Palo Alto Networks CSAF",
		Category:     "vendor",
		Region:       "US",
		Protocol:     "csaf_2_0",
		PriorityRank: 10,
		Config: map[string]any{
			"feed_url":    srv.URL + "/.well-known/csaf/provider-metadata.json",
			"auth_header": "X-CSAF-Token",
			"auth_token":  "secret-csaf-123",
			"region":      "US",
			"max_items":   10,
		},
	}

	csafCol, err := reg.ResolveForSource(paloSource)
	require.NoError(t, err)
	assert.Equal(t, "palo-alto-csaf", csafCol.Slug())
	assert.Equal(t, "csaf_2_0", csafCol.Metadata().Protocol)

	advisories, nextCursor, err := csafCol.Fetch(context.Background(), collector.FetchRequest{
		Config: paloSource.Config,
	})
	require.NoError(t, err)
	assert.Equal(t, "secret-csaf-123", gotCSAFAuth)
	require.Len(t, advisories, 2)
	assert.Equal(t, "PAN-SA-2026-0010", advisories[0].ExternalID)
	assert.Equal(t, []string{"CVE-2026-34001", "CVE-2026-34002"}, advisories[0].CVEIDs)
	assert.Equal(t, "PAN-SA-2026-0005", advisories[1].ExternalID)
	assert.Empty(t, advisories[1].CVEIDs, "Pre-CVE CSAF advisory should have 0 CVE IDs")
	assert.Equal(t, "HIGH", advisories[1].Severity)

	// Re-fetching with persisted cursor should skip already-seen advisories.
	secondBatch, _, err := csafCol.Fetch(context.Background(), collector.FetchRequest{
		Cursor: nextCursor,
		Config: paloSource.Config,
	})
	require.NoError(t, err)
	assert.Empty(t, secondBatch)

	// 2. Config-driven custom RSS 2.0 source with external_id_regex & Pre-CVE item.
	rssSource := &domain.Source{
		Slug:     "custom-rss",
		Name:     "Custom Vendor RSS",
		Category: "generic",
		Region:   "EU",
		Protocol: "rss",
		Config: map[string]any{
			"feed_url":          srv.URL + "/feeds/custom.rss",
			"auth_token":        "tok-rss-99",
			"region":            "EU",
			"external_id_regex": `(EX-SA-\d{4}-\d{3})`,
		},
	}

	rssCol, err := reg.ResolveForSource(rssSource)
	require.NoError(t, err)
	assert.Equal(t, "custom-rss", rssCol.Slug())

	rssAdvs, rssCursor, err := rssCol.Fetch(context.Background(), collector.FetchRequest{
		Config: rssSource.Config,
	})
	require.NoError(t, err)
	assert.Equal(t, "Bearer tok-rss-99", gotRSSAuth)
	require.Len(t, rssAdvs, 2)

	assert.Equal(t, "EX-SA-2026-001", rssAdvs[0].ExternalID)
	assert.Equal(t, "EU", rssAdvs[0].Region)
	assert.Equal(t, []string{"CVE-2026-41001", "CVE-2026-41002"}, rssAdvs[0].CVEIDs)
	assert.Contains(t, rssAdvs[0].ContentMarkdown, "## Summary")
	assert.Contains(t, rssAdvs[0].ContentMarkdown, "`/api/v1/sync`")
	assert.Contains(t, rssAdvs[0].ContentMarkdown, "[Patch Notes](https://security.example.org/patches/4.2.1)")

	assert.Equal(t, "EX-SA-2026-002", rssAdvs[1].ExternalID)
	assert.Empty(t, rssAdvs[1].CVEIDs, "Pre-CVE RSS item should remain Pre-CVE safe with empty CVEIDs")
	assert.NotEmpty(t, rssCursor["last_published_at"])

	// Re-fetching with cursor returns 0 new items.
	rssSecond, _, err := rssCol.Fetch(context.Background(), collector.FetchRequest{
		Cursor: rssCursor,
		Config: rssSource.Config,
	})
	require.NoError(t, err)
	assert.Empty(t, rssSecond)

	// 3. Config-driven custom Atom 1.0 source via same NewRSSFactory.
	atomSource := &domain.Source{
		Slug:     "custom-atom",
		Name:     "Custom Atom Feed",
		Category: "generic",
		Region:   "GLOBAL",
		Protocol: "atom",
		Config: map[string]any{
			"feed_url": srv.URL + "/feeds/custom.atom",
		},
	}
	atomCol, err := reg.ResolveForSource(atomSource)
	require.NoError(t, err)
	assert.Equal(t, "atom", atomCol.Metadata().Protocol)

	atomAdvs, _, err := atomCol.Fetch(context.Background(), collector.FetchRequest{
		Config: atomSource.Config,
	})
	require.NoError(t, err)
	require.Len(t, atomAdvs, 1)
	assert.Equal(t, "ATOM-ADV-2026-77", atomAdvs[0].ExternalID)
	assert.Equal(t, []string{"CVE-2026-52001"}, atomAdvs[0].CVEIDs)
	assert.Equal(t, "https://security.example.org/atom/ATOM-ADV-2026-77", atomAdvs[0].SourceURL)
	assert.Contains(t, atomAdvs[0].ContentMarkdown, "### Remediation")
}

func TestCSAFCollector_DirectDocumentAndDirectROLIE(t *testing.T) {
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/direct-doc.json":
			_, _ = w.Write(mustReadFixture(t, "pan-sa-2026-0010.json"))
		case "/rolie.json":
			body := strings.ReplaceAll(string(mustReadFixture(t, "rolie-feed.json")), "{{BASE_URL}}", baseURL)
			_, _ = w.Write([]byte(body))
		case "/csaf/pan-sa-2026-0010.json":
			_, _ = w.Write(mustReadFixture(t, "pan-sa-2026-0010.json"))
		case "/csaf/pan-sa-2026-0005.json":
			_, _ = w.Write(mustReadFixture(t, "pan-sa-2026-0005.json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	col, err := generic.NewCSAFCollector(newTestHTTPClient(), generic.CSAFConfig{
		Slug:    "direct-csaf",
		FeedURL: srv.URL + "/direct-doc.json",
	})
	require.NoError(t, err)

	advs, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 1)
	assert.Equal(t, "PAN-SA-2026-0010", advs[0].ExternalID)

	// Direct ROLIE URL via req.Config override with Since filter excluding older March entry.
	since := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	advs, _, err = col.Fetch(context.Background(), collector.FetchRequest{
		Since: since,
		Config: map[string]any{
			"feed_url": srv.URL + "/rolie.json",
		},
	})
	require.NoError(t, err)
	require.Len(t, advs, 1)
	assert.Equal(t, "PAN-SA-2026-0010", advs[0].ExternalID)
}

func TestHTMLToMarkdown(t *testing.T) {
	input := `<!-- hidden comment --><script>alert(1)</script>
	<h1>Advisory Title</h1>
	<p>Visit <a href="https://example.com/fix">Patch Guide</a> for <strong>critical</strong> details &amp; <code>v2.1</code>.</p>
	<ul><li>First item</li><li>Second <em>item</em></li></ul>
	<table><tr><th>Product</th><th>Fixed</th></tr><tr><td>EdgeOS</td><td>2.1.4</td></tr></table>`

	got := generic.HTMLToMarkdown(input)
	assert.NotContains(t, got, "alert(1)")
	assert.NotContains(t, got, "hidden comment")
	assert.Contains(t, got, "# Advisory Title")
	assert.Contains(t, got, "[Patch Guide](https://example.com/fix)")
	assert.Contains(t, got, "**critical**")
	assert.Contains(t, got, "`v2.1`")
	assert.Contains(t, got, "- First item")
	assert.Contains(t, got, "- Second *item*")
	assert.Contains(t, got, "| EdgeOS | 2.1.4 |")
}

func TestParseCSAFDocument_RelationshipsAndJSONIndex(t *testing.T) {
	rawDoc := []byte(`{
		"document": {
			"category": "csaf_security_advisory",
			"csaf_version": "2.0",
			"title": "Vendor Appliance Kernel Advisory",
			"tracking": {
				"id": "VEND-2026-01",
				"initial_release_date": "2026-04-01T00:00:00Z",
				"current_release_date": "2026-04-02T00:00:00Z"
			}
		},
		"product_tree": {
			"full_product_names": [
				{
					"product_id": "COMP-KERNEL",
					"name": "Kernel 5.15",
					"product_identification_helper": {
						"cpe": "cpe:2.3:o:acme:kernel:5.15:*:*:*:*:*:*:*"
					}
				},
				{
					"product_id": "OS-APPLIANCE",
					"name": "Acme Appliance 2.0",
					"product_identification_helper": {
						"cpe": "cpe:2.3:h:acme:appliance:2.0:*:*:*:*:*:*:*"
					}
				}
			],
			"relationships": [
				{
					"category": "default_component_of",
					"product_reference": "COMP-KERNEL",
					"relates_to_product_reference": "OS-APPLIANCE",
					"full_product_name": {
						"product_id": "REL-KERNEL-APPLIANCE",
						"name": "Kernel 5.15 as component of Acme Appliance 2.0"
					}
				}
			]
		},
		"vulnerabilities": [
			{
				"cve": "CVE-2026-90001",
				"product_status": {
					"known_affected": ["REL-KERNEL-APPLIANCE"]
				},
				"scores": [
					{
						"cvss_v3": {
							"version": "3.0",
							"baseScore": 7.5,
							"vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
						}
					},
					{
						"cvss_v3": {
							"version": "3.1",
							"baseScore": 7.5,
							"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
						}
					}
				]
			}
		]
	}`)

	adv, err := generic.ParseCSAFDocument(rawDoc, generic.CSAFParseOptions{})
	require.NoError(t, err)
	assert.Equal(t, "VEND-2026-01", adv.ExternalID)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", adv.CVSSVector, "v3.1 should win tie over v3.0")
	require.Len(t, adv.AffectedPackages, 1)
	assert.Equal(t, "acme", adv.AffectedPackages[0].VendorNorm)
	assert.Equal(t, "kernel", adv.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "5.15", adv.AffectedPackages[0].VersionStart)

	// Verify JSON index array + fault-isolated skipping of 404 item.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`["/doc-ok.json", "/doc-missing.json"]`))
		case "/doc-ok.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(rawDoc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	col, err := generic.NewCSAFCollector(newTestHTTPClient(), generic.CSAFConfig{
		Slug:    "index-csaf",
		FeedURL: srv.URL + "/index.json",
	})
	require.NoError(t, err)
	advs, _, err := col.Fetch(context.Background(), collector.FetchRequest{})
	require.NoError(t, err)
	require.Len(t, advs, 1)
	assert.Equal(t, "VEND-2026-01", advs[0].ExternalID)

	// Verify factory validation errors on missing feed_url and bad regex.
	reg := collector.NewRegistry()
	require.NoError(t, reg.RegisterFactory("csaf_2_0", generic.NewCSAFFactory(newTestHTTPClient())))
	require.NoError(t, reg.RegisterFactory("rss", generic.NewRSSFactory(newTestHTTPClient())))

	_, err = reg.ResolveForSource(&domain.Source{Slug: "bad-csaf", Protocol: "csaf_2_0"})
	require.ErrorIs(t, err, domain.ErrInvalidInput)

	_, err = reg.ResolveForSource(&domain.Source{
		Slug:     "bad-rss",
		Protocol: "rss",
		Config:   map[string]any{"feed_url": "https://example.com/rss", "external_id_regex": "[unclosed"},
	})
	require.ErrorIs(t, err, domain.ErrInvalidInput)
}
