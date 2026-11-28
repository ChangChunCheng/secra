package cisco

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/generic"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// Slug is the canonical Source slug for Cisco Security Advisories.
	Slug = "cisco"
	// DefaultFeedURL is Cisco's public zero-key CSAF 2.0 provider-metadata.json endpoint.
	DefaultFeedURL = "https://sec.cloudapps.cisco.com/security/center/contentxml/CiscoSecurityAdvisory/provider-metadata.json"
	// DefaultOAuthTokenURL is Cisco's OAuth2 client_credentials token endpoint for optional openVuln API enrichment.
	DefaultOAuthTokenURL = "https://id.cisco.com/oauth2/default/v1/token"
	// DefaultOpenVulnBaseURL is Cisco's openVuln API v2 base URL for optional enrichment.
	DefaultOpenVulnBaseURL = "https://apix.cisco.com/security/advisories/v2"
	// DefaultCron is the default polling schedule for Cisco advisories.
	DefaultCron = "0 0 */2 * * *"
	// DefaultPriority ranks Vendor/CNA advisories highest for Canonical Score precedence.
	DefaultPriority = 10
)

// Config configures the Cisco Security Advisories Collector.
// All fields are optional; zero-value Config uses Cisco's public zero-key CSAF 2.0 feed.
type Config struct {
	FeedURL         string
	ClientID        string
	ClientSecret    string
	OAuthTokenURL   string
	OpenVulnBaseURL string
	MaxItems        int
}

// Collector ingests Cisco Security Advisories via Cisco's public CSAF 2.0 ROLIE feed
// (reusing generic.CSAFCollector / generic.ParseCSAFDocument), with an optional
// OAuth2 openVuln API v2 enrichment seam when credentials are supplied.
type Collector struct {
	client *collector.RateLimitedHTTPClient
	csaf   *generic.CSAFCollector
	cfg    Config
	meta   collector.SourceMetadata

	tokenMu     sync.Mutex
	accessToken string
	tokenExpiry time.Time
	tokenKey    string
}

// New constructs a Cisco Security Advisories Collector.
func New(client *collector.RateLimitedHTTPClient, cfg Config) *Collector {
	httpClient := generic.EnsureHTTPClient(client)

	feedURL := strings.TrimSpace(cfg.FeedURL)
	if feedURL == "" {
		feedURL = DefaultFeedURL
	}
	oauthURL := strings.TrimSpace(cfg.OAuthTokenURL)
	if oauthURL == "" {
		oauthURL = DefaultOAuthTokenURL
	}
	openVulnURL := strings.TrimRight(strings.TrimSpace(cfg.OpenVulnBaseURL), "/")
	if openVulnURL == "" {
		openVulnURL = DefaultOpenVulnBaseURL
	}
	maxItems := cfg.MaxItems
	if maxItems <= 0 {
		maxItems = generic.DefaultMaxItems
	}

	resolved := Config{
		FeedURL:         feedURL,
		ClientID:        strings.TrimSpace(cfg.ClientID),
		ClientSecret:    strings.TrimSpace(cfg.ClientSecret),
		OAuthTokenURL:   oauthURL,
		OpenVulnBaseURL: openVulnURL,
		MaxItems:        maxItems,
	}

	csafCol, _ := generic.NewCSAFCollector(httpClient, generic.CSAFConfig{
		Slug:            Slug,
		Name:            "Cisco Security Advisories",
		Category:        "vendor",
		Region:          "GLOBAL",
		DefaultCron:     DefaultCron,
		DefaultPriority: DefaultPriority,
		Description:     "Cisco PSIRT Security Advisories via public CSAF 2.0 ROLIE feed with optional openVuln OAuth2 enrichment",
		FeedURL:         resolved.FeedURL,
		DefaultVendor:   "cisco",
		MaxItems:        resolved.MaxItems,
		ExtraTags:       []string{"cisco", "vendor"},
	})

	return &Collector{
		client: httpClient,
		csaf:   csafCol,
		cfg:    resolved,
		meta:   csafCol.Metadata(),
	}
}

// Slug implements collector.Collector.
func (c *Collector) Slug() string { return c.meta.Slug }

// Metadata implements collector.Collector.
func (c *Collector) Metadata() collector.SourceMetadata { return c.meta }

// Fetch implements collector.Collector.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	advisories, nextCursor, err := c.csaf.Fetch(ctx, req)
	if err != nil {
		return nil, nil, err
	}

	clientID, clientSecret, oauthURL, openVulnURL := c.resolveOAuthConfig(req.Config)
	if clientID == "" || clientSecret == "" || len(advisories) == 0 {
		return advisories, nextCursor, nil
	}

	token, err := c.getOAuthToken(ctx, oauthURL, clientID, clientSecret)
	if err != nil {
		// Fault-isolated enrichment: zero-key CSAF results still succeed if openVuln OAuth is unavailable.
		return advisories, nextCursor, nil
	}

	for i := range advisories {
		if ctx.Err() != nil {
			break
		}
		if strings.TrimSpace(advisories[i].ExternalID) == "" {
			continue
		}
		enriched, enrichErr := c.fetchOpenVulnAdvisory(ctx, openVulnURL, token, advisories[i].ExternalID)
		if enrichErr != nil || enriched == nil {
			continue
		}
		advisories[i] = mergeOpenVulnEnrichment(advisories[i], enriched)
	}

	return advisories, nextCursor, nil
}

func (c *Collector) resolveOAuthConfig(reqCfg map[string]any) (clientID, clientSecret, oauthURL, openVulnURL string) {
	clientID = generic.ConfigString(reqCfg, "cisco_client_id", "client_id")
	if clientID == "" {
		clientID = c.cfg.ClientID
	}
	if clientID == "" {
		clientID = strings.TrimSpace(os.Getenv("CISCO_CLIENT_ID"))
	}

	clientSecret = generic.ConfigString(reqCfg, "cisco_client_secret", "client_secret")
	if clientSecret == "" {
		clientSecret = c.cfg.ClientSecret
	}
	if clientSecret == "" {
		clientSecret = strings.TrimSpace(os.Getenv("CISCO_CLIENT_SECRET"))
	}

	oauthURL = generic.ConfigString(reqCfg, "oauth_token_url", "cisco_oauth_token_url")
	if oauthURL == "" {
		oauthURL = c.cfg.OAuthTokenURL
	}

	openVulnURL = strings.TrimRight(generic.ConfigString(reqCfg, "openvuln_base_url", "cisco_openvuln_base_url"), "/")
	if openVulnURL == "" {
		openVulnURL = c.cfg.OpenVulnBaseURL
	}
	return clientID, clientSecret, oauthURL, openVulnURL
}

type oauthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

func (c *Collector) getOAuthToken(ctx context.Context, tokenURL, clientID, clientSecret string) (string, error) {
	cacheKey := tokenURL + "|" + clientID
	now := time.Now().UTC()

	c.tokenMu.Lock()
	if c.accessToken != "" && c.tokenKey == cacheKey && now.Add(30*time.Second).Before(c.tokenExpiry) {
		tok := c.accessToken
		c.tokenMu.Unlock()
		return tok, nil
	}
	c.tokenMu.Unlock()

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	bodyBytes := []byte(form.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return "", fmt.Errorf("build Cisco OAuth2 request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(string(bodyBytes))), nil
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Cisco OAuth2 token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read Cisco OAuth2 token response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return "", &collector.HTTPStatusError{
			URL:         tokenURL,
			StatusCode:  resp.StatusCode,
			BodySnippet: strings.TrimSpace(string(respBody)),
		}
	}

	var parsed oauthTokenResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode Cisco OAuth2 token response: %w", err)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", fmt.Errorf("empty access_token in Cisco OAuth2 response")
	}

	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 55 * time.Minute
	}

	c.tokenMu.Lock()
	c.accessToken = strings.TrimSpace(parsed.AccessToken)
	c.tokenExpiry = now.Add(ttl)
	c.tokenKey = cacheKey
	c.tokenMu.Unlock()

	return c.accessToken, nil
}

type openVulnResponse struct {
	Advisories []openVulnAdvisory `json:"advisories"`
}

type openVulnAdvisory struct {
	AdvisoryID     string   `json:"advisoryId"`
	AdvisoryTitle  string   `json:"advisoryTitle"`
	BugIDs         []string `json:"bugIDs"`
	CVEs           []string `json:"cves"`
	CVSSBaseScore  string   `json:"cvssBaseScore"`
	CWEs           []string `json:"cwe"`
	SIR            string   `json:"sir"`
	PublicationURL string   `json:"publicationUrl"`
	Summary        string   `json:"summary"`
	ProductNames   []string `json:"productNames"`
	FirstFixed     []string `json:"firstFixed"`
	IOSRelease     []string `json:"iosRelease"`
	Workarounds    string   `json:"workarounds"`
}

func (c *Collector) fetchOpenVulnAdvisory(ctx context.Context, baseURL, token, advisoryID string) (*openVulnAdvisory, error) {
	endpoint := fmt.Sprintf("%s/advisory/%s", baseURL, url.PathEscape(strings.TrimSpace(advisoryID)))
	var resp openVulnResponse
	if _, err := c.client.GetJSON(ctx, endpoint, map[string]string{
		"Authorization": "Bearer " + token,
	}, &resp); err != nil {
		return nil, err
	}
	if len(resp.Advisories) == 0 {
		return nil, nil
	}
	return &resp.Advisories[0], nil
}

func mergeOpenVulnEnrichment(adv collector.NormalizedAdvisory, ov *openVulnAdvisory) collector.NormalizedAdvisory {
	if ov == nil {
		return adv
	}

	// Merge CVEs.
	if len(ov.CVEs) > 0 {
		combined := make([]string, 0, len(adv.CVEIDs)+len(ov.CVEs))
		combined = append(combined, adv.CVEIDs...)
		combined = append(combined, ov.CVEs...)
		adv.CVEIDs = ingest.NormalizeCVEIDs(combined, false)
	}

	// Merge CWEs.
	if len(ov.CWEs) > 0 {
		combined := make([]string, 0, len(adv.CWEs)+len(ov.CWEs))
		combined = append(combined, adv.CWEs...)
		combined = append(combined, ov.CWEs...)
		adv.CWEs = ingest.NormalizeCWEIDs(combined...)
	}

	// Fill or upgrade CVSS score / severity if missing.
	if scoreStr := strings.TrimSpace(ov.CVSSBaseScore); scoreStr != "" && !strings.EqualFold(scoreStr, "NA") {
		if parsed, err := strconv.ParseFloat(scoreStr, 64); err == nil {
			if adv.CVSSScore == nil || parsed > *adv.CVSSScore {
				v := parsed
				adv.CVSSScore = &v
			}
		}
	}
	if sirSev := generic.NormalizeSeverity(ov.SIR); sirSev != "" {
		if adv.Severity == "" || adv.Severity == string(domain.SeverityUnknown) ||
			generic.SeverityRank(sirSev) > generic.SeverityRank(adv.Severity) {
			adv.Severity = sirSev
		}
	}

	// Enrich SourceURL & References.
	if pubURL := strings.TrimSpace(ov.PublicationURL); pubURL != "" {
		if adv.SourceURL == "" || strings.HasSuffix(strings.ToLower(adv.SourceURL), ".json") {
			adv.SourceURL = pubURL
		}
		adv.References = generic.DedupeReferences(append(adv.References, collector.NormalizedReference{
			URL:     pubURL,
			RefType: "advisory",
			Label:   "Cisco Security Advisory (openVuln)",
		}))
	}

	// Enrich Tags with Cisco Bug IDs and openVuln marker.
	extraTags := []string{"cisco-openvuln"}
	for _, bug := range ov.BugIDs {
		b := strings.TrimSpace(bug)
		if b != "" && !strings.EqualFold(b, "NA") {
			extraTags = append(extraTags, "cisco-bug:"+b)
		}
	}
	adv.Tags = generic.MergeTags(adv.Tags, extraTags)

	// Enrich Remediation with workarounds if present.
	if wa := strings.TrimSpace(ov.Workarounds); wa != "" && !strings.EqualFold(wa, "NA") {
		if !strings.Contains(adv.Remediation, wa) {
			if adv.Remediation != "" {
				adv.Remediation += "\n\n"
			}
			adv.Remediation += "[workaround] " + wa
		}
	}

	// Enrich FixedVersion on affected packages if openVuln supplies firstFixed.
	var firstFixedClean []string
	for _, ff := range ov.FirstFixed {
		v := strings.TrimSpace(ff)
		if v != "" && !strings.EqualFold(v, "NA") {
			firstFixedClean = append(firstFixedClean, v)
		}
	}
	if len(firstFixedClean) > 0 && len(adv.AffectedPackages) > 0 {
		for i := range adv.AffectedPackages {
			if adv.AffectedPackages[i].FixedVersion == "" {
				adv.AffectedPackages[i].FixedVersion = firstFixedClean[0]
			}
		}
	}

	// If CSAF had no affected packages, populate from openVuln productNames.
	if len(adv.AffectedPackages) == 0 && len(ov.ProductNames) > 0 {
		var pkgs []collector.NormalizedAffectedPackage
		fixedVer := ""
		if len(firstFixedClean) > 0 {
			fixedVer = firstFixedClean[0]
		}
		for _, pn := range ov.ProductNames {
			norm := generic.NormalizeIdentifier(pn)
			if norm == "" || strings.EqualFold(norm, "na") {
				continue
			}
			pkgs = append(pkgs, collector.NormalizedAffectedPackage{
				VendorNorm:    "cisco",
				ProductNorm:   norm,
				VersionScheme: domain.VersionSchemeVendor,
				FixedVersion:  fixedVer,
			})
		}
		adv.AffectedPackages = generic.DedupeAffectedPackages(pkgs)
	}

	return adv
}
