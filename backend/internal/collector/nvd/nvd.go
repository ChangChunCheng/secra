package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// Slug is the canonical Source slug for the NIST NVD API v2 collector.
	Slug = "nvd"
	// DefaultBaseURL is the public zero-key NVD CVE API v2.0 endpoint.
	DefaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// DefaultResultsPerPage is the NVD API v2 maximum page size.
	DefaultResultsPerPage = 2000
	// DefaultMaxWindowDays is the maximum date span accepted by NVD API v2 per query.
	DefaultMaxWindowDays = 120
	// DefaultLookbackDays is used when neither cursor nor FetchRequest.Since is supplied.
	DefaultLookbackDays = 90
	// EnvAPIKey is the optional environment variable for accelerating NVD API v2 rate limits.
	EnvAPIKey = "NVD_API_KEY"
	// CursorKeyLastModified stores the incremental last-modified watermark in sources.cursor_state.
	CursorKeyLastModified = "last_modified"

	nvdTimestampLayout = "2006-01-02T15:04:05.000Z"
	nvdDetailURLPrefix = "https://nvd.nist.gov/vuln/detail/"
)

var (
	// RateLimitWithoutKey matches NVD's documented public rate limit (5 requests / 30s).
	RateLimitWithoutKey = collector.HostRateLimit{Requests: 5, Window: 30 * time.Second}
	// RateLimitWithKey matches NVD's documented authenticated rate limit (50 requests / 30s).
	RateLimitWithKey = collector.HostRateLimit{Requests: 50, Window: 30 * time.Second}
)

// Compile-time check that Collector implements collector.Collector.
var _ collector.Collector = (*Collector)(nil)

// Config configures the NIST NVD API v2 Collector.
type Config struct {
	BaseURL          string
	APIKey           string
	ResultsPerPage   int
	MaxWindowDays    int
	NoKeyRateLimit   collector.HostRateLimit
	WithKeyRateLimit collector.HostRateLimit
	Now              func() time.Time
}

// Collector ingests Vulnerability advisories from NIST NVD API v2.0.
type Collector struct {
	httpClient       *collector.RateLimitedHTTPClient
	baseURL          string
	apiKey           string
	resultsPerPage   int
	maxWindow        time.Duration
	noKeyRateLimit   collector.HostRateLimit
	withKeyRateLimit collector.HostRateLimit
	now              func() time.Time

	limitMu       sync.Mutex
	appliedHost   string
	appliedHasKey bool
	limitApplied  bool
}

// New constructs a zero-key-ready NIST NVD API v2 Collector with adaptive rate limiting.
func New(httpClient *collector.RateLimitedHTTPClient, cfg Config) *Collector {
	if httpClient == nil {
		httpClient = collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{})
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	resultsPerPage := cfg.ResultsPerPage
	if resultsPerPage <= 0 || resultsPerPage > DefaultResultsPerPage {
		resultsPerPage = DefaultResultsPerPage
	}

	maxWindowDays := cfg.MaxWindowDays
	if maxWindowDays <= 0 || maxWindowDays > DefaultMaxWindowDays {
		maxWindowDays = DefaultMaxWindowDays
	}

	noKeyLimit := cfg.NoKeyRateLimit
	if noKeyLimit.Requests <= 0 || noKeyLimit.Window <= 0 {
		noKeyLimit = RateLimitWithoutKey
	}

	withKeyLimit := cfg.WithKeyRateLimit
	if withKeyLimit.Requests <= 0 || withKeyLimit.Window <= 0 {
		withKeyLimit = RateLimitWithKey
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	c := &Collector{
		httpClient:       httpClient,
		baseURL:          baseURL,
		apiKey:           strings.TrimSpace(cfg.APIKey),
		resultsPerPage:   resultsPerPage,
		maxWindow:        time.Duration(maxWindowDays) * 24 * time.Hour,
		noKeyRateLimit:   noKeyLimit,
		withKeyRateLimit: withKeyLimit,
		now:              nowFn,
	}

	c.ensureHostRateLimit(c.baseURL, c.resolveAPIKey(nil))
	return c
}

// Register creates and registers the NVD API v2 Collector in registry.
func Register(registry *collector.Registry, httpClient *collector.RateLimitedHTTPClient, cfg Config) error {
	return registry.Register(New(httpClient, cfg))
}

// RateLimitForAPIKey returns the adaptive NVD host rate limit for the given API key.
func RateLimitForAPIKey(apiKey string) collector.HostRateLimit {
	if strings.TrimSpace(apiKey) != "" {
		return RateLimitWithKey
	}
	return RateLimitWithoutKey
}

// Slug returns the canonical Source slug ("nvd").
func (c *Collector) Slug() string {
	return Slug
}

// Metadata returns static capabilities and defaults matching SECRA's Source catalog.
func (c *Collector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            Slug,
		Name:            "NIST NVD v2",
		Category:        "nvd",
		Region:          "US",
		Protocol:        "nvd_api_v2",
		DefaultCron:     "0 */15 * * * *",
		DefaultPriority: 20,
		Description:     "NIST National Vulnerability Database API v2.0 with zero-key default and optional NVD_API_KEY acceleration.",
	}
}

// Fetch performs incremental or backfill polling against NVD API v2.0, automatically chunking
// date windows exceeding 120 days and paginating via startIndex/resultsPerPage.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	baseURL := c.resolveBaseURL(req.Config)
	apiKey := c.resolveAPIKey(req.Config)
	resultsPerPage := c.resolveResultsPerPage(req.Config)

	c.ensureHostRateLimit(baseURL, apiKey)

	prevCursorTime, hasPrevCursor := parseCursorTime(req.Cursor)
	start, end := c.resolveTimeWindow(req, prevCursorTime, hasPrevCursor)

	nextCursor := cloneCursor(req.Cursor)
	if start.After(end) {
		return []collector.NormalizedAdvisory{}, nextCursor, nil
	}

	headers := map[string]string{}
	if apiKey != "" {
		headers["apiKey"] = apiKey
	}

	windows := splitTimeWindow(start, end, c.maxWindow)
	byExternalID := make(map[string]collector.NormalizedAdvisory)
	order := make([]string, 0)
	var maxLastMod time.Time

	for _, win := range windows {
		startIndex := 0
		for {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}

			queryURL, err := buildNVDURL(baseURL, win.start, win.end, startIndex, resultsPerPage)
			if err != nil {
				return nil, nil, fmt.Errorf("build NVD query URL: %w", err)
			}

			var page nvdResponse
			if _, err := c.httpClient.GetJSON(ctx, queryURL, headers, &page); err != nil {
				return nil, nil, fmt.Errorf("fetch NVD page (startIndex=%d, window=%s..%s): %w",
					startIndex, win.start.Format(nvdTimestampLayout), win.end.Format(nvdTimestampLayout), err)
			}

			for _, rawItem := range page.Vulnerabilities {
				adv, lastMod, ok, err := normalizeNVDVulnerability(rawItem)
				if err != nil {
					return nil, nil, fmt.Errorf("parse NVD vulnerability entry: %w", err)
				}
				if !ok {
					continue
				}

				if !lastMod.IsZero() && lastMod.After(maxLastMod) {
					maxLastMod = lastMod
				}

				if existing, exists := byExternalID[adv.ExternalID]; !exists {
					order = append(order, adv.ExternalID)
					byExternalID[adv.ExternalID] = adv
				} else if !adv.UpdatedAt.Before(existing.UpdatedAt) {
					byExternalID[adv.ExternalID] = adv
				}
			}

			fetched := len(page.Vulnerabilities)
			if fetched == 0 {
				break
			}
			startIndex += fetched
			if startIndex >= page.TotalResults {
				break
			}
		}
	}

	advisories := make([]collector.NormalizedAdvisory, 0, len(order))
	for _, id := range order {
		advisories = append(advisories, byExternalID[id])
	}

	// Advance cursor monotonically so historical CLI backfills never rewind live watermarks.
	candidateCursor := maxLastMod
	if candidateCursor.IsZero() {
		candidateCursor = end
	}
	if hasPrevCursor && prevCursorTime.After(candidateCursor) {
		candidateCursor = prevCursorTime
	}
	if !candidateCursor.IsZero() {
		nextCursor[CursorKeyLastModified] = candidateCursor.UTC().Format(nvdTimestampLayout)
	}

	return advisories, nextCursor, nil
}

func (c *Collector) resolveBaseURL(cfg map[string]any) string {
	if raw := getConfigString(cfg, "base_url", "baseURL", "url"); raw != "" {
		return raw
	}
	return c.baseURL
}

func (c *Collector) resolveAPIKey(cfg map[string]any) string {
	if raw := getConfigString(cfg, "api_key", "apiKey", "nvd_api_key"); raw != "" {
		return raw
	}
	if c.apiKey != "" {
		return c.apiKey
	}
	return strings.TrimSpace(os.Getenv(EnvAPIKey))
}

func (c *Collector) resolveResultsPerPage(cfg map[string]any) int {
	if cfg != nil {
		for _, key := range []string{"results_per_page", "resultsPerPage"} {
			if raw, ok := cfg[key]; ok {
				switch v := raw.(type) {
				case int:
					if v > 0 && v <= DefaultResultsPerPage {
						return v
					}
				case float64:
					if int(v) > 0 && int(v) <= DefaultResultsPerPage {
						return int(v)
					}
				case string:
					if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n <= DefaultResultsPerPage {
						return n
					}
				}
			}
		}
	}
	return c.resultsPerPage
}

func (c *Collector) ensureHostRateLimit(rawBaseURL, apiKey string) {
	u, err := url.Parse(rawBaseURL)
	if err != nil || u.Host == "" {
		return
	}
	hostKey := strings.ToLower(strings.TrimSpace(u.Host))
	hasKey := strings.TrimSpace(apiKey) != ""

	c.limitMu.Lock()
	defer c.limitMu.Unlock()

	if c.limitApplied && c.appliedHost == hostKey && c.appliedHasKey == hasKey {
		return
	}

	limit := c.noKeyRateLimit
	if hasKey {
		limit = c.withKeyRateLimit
	}
	c.httpClient.SetHostLimit(hostKey, limit)
	c.appliedHost = hostKey
	c.appliedHasKey = hasKey
	c.limitApplied = true
}

func (c *Collector) resolveTimeWindow(req collector.FetchRequest, prevCursor time.Time, hasPrevCursor bool) (time.Time, time.Time) {
	end := c.now().UTC()
	if !req.Until.IsZero() {
		end = req.Until.UTC()
	}

	var start time.Time
	switch {
	case req.IsBackfill && !req.Since.IsZero():
		start = req.Since.UTC()
	case hasPrevCursor:
		start = prevCursor.UTC()
	case !req.Since.IsZero():
		start = req.Since.UTC()
	default:
		start = end.AddDate(0, 0, -DefaultLookbackDays)
	}

	return start, end
}

type timeWindow struct {
	start time.Time
	end   time.Time
}

func splitTimeWindow(start, end time.Time, maxSpan time.Duration) []timeWindow {
	if maxSpan <= 0 {
		maxSpan = time.Duration(DefaultMaxWindowDays) * 24 * time.Hour
	}
	if !end.After(start) {
		return []timeWindow{{start: start, end: end}}
	}

	var windows []timeWindow
	cur := start
	for cur.Before(end) {
		next := cur.Add(maxSpan)
		if next.After(end) {
			next = end
		}
		windows = append(windows, timeWindow{start: cur, end: next})
		cur = next
	}
	return windows
}

func buildNVDURL(baseURL string, start, end time.Time, startIndex, resultsPerPage int) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("lastModStartDate", start.UTC().Format(nvdTimestampLayout))
	q.Set("lastModEndDate", end.UTC().Format(nvdTimestampLayout))
	q.Set("startIndex", strconv.Itoa(startIndex))
	q.Set("resultsPerPage", strconv.Itoa(resultsPerPage))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// NVD API v2 wire schema types.

type nvdResponse struct {
	ResultsPerPage  int               `json:"resultsPerPage"`
	StartIndex      int               `json:"startIndex"`
	TotalResults    int               `json:"totalResults"`
	Format          string            `json:"format"`
	Version         string            `json:"version"`
	Timestamp       string            `json:"timestamp"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

type nvdVulnerabilityEnvelope struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID                    string             `json:"id"`
	SourceIdentifier      string             `json:"sourceIdentifier"`
	Published             string             `json:"published"`
	LastModified          string             `json:"lastModified"`
	VulnStatus            string             `json:"vulnStatus"`
	Descriptions          []nvdLangString    `json:"descriptions"`
	Metrics               nvdMetrics         `json:"metrics"`
	Weaknesses            []nvdWeakness      `json:"weaknesses"`
	Configurations        []nvdConfiguration `json:"configurations"`
	References            []nvdReference     `json:"references"`
	CISAExploitAdd        string             `json:"cisaExploitAdd"`
	CISAActionDue         string             `json:"cisaActionDue"`
	CISARequiredAction    string             `json:"cisaRequiredAction"`
	CISAVulnerabilityName string             `json:"cisaVulnerabilityName"`
}

type nvdLangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	CVSSMetricV31 []nvdCVSSMetricV3 `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetricV3 `json:"cvssMetricV30"`
	CVSSMetricV40 []nvdCVSSMetricV4 `json:"cvssMetricV40"`
	CVSSMetricV2  []nvdCVSSMetricV2 `json:"cvssMetricV2"`
}

type nvdCVSSMetricV3 struct {
	Source   string        `json:"source"`
	Type     string        `json:"type"`
	CVSSData nvdCVSSDataV3 `json:"cvssData"`
}

type nvdCVSSDataV3 struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdCVSSMetricV4 struct {
	Source   string        `json:"source"`
	Type     string        `json:"type"`
	CVSSData nvdCVSSDataV4 `json:"cvssData"`
}

type nvdCVSSDataV4 struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdCVSSMetricV2 struct {
	Source       string        `json:"source"`
	Type         string        `json:"type"`
	CVSSData     nvdCVSSDataV2 `json:"cvssData"`
	BaseSeverity string        `json:"baseSeverity"`
}

type nvdCVSSDataV2 struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
}

type nvdWeakness struct {
	Source      string          `json:"source"`
	Type        string          `json:"type"`
	Description []nvdLangString `json:"description"`
}

type nvdConfiguration struct {
	Operator string    `json:"operator"`
	Nodes    []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	MatchCriteriaID       string `json:"matchCriteriaId"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

func normalizeNVDVulnerability(raw json.RawMessage) (collector.NormalizedAdvisory, time.Time, bool, error) {
	var env nvdVulnerabilityEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return collector.NormalizedAdvisory{}, time.Time{}, false, err
	}

	cve := env.CVE
	cveID := strings.ToUpper(strings.TrimSpace(cve.ID))
	if cveID == "" {
		return collector.NormalizedAdvisory{}, time.Time{}, false, nil
	}

	desc := extractEnglishDescription(cve.Descriptions)
	score, severity, vector := extractBestCVSS(cve.Metrics)
	cwes := extractNVDWeaknesses(cve.Weaknesses)
	pkgs := extractNVDAffectedPackages(cve.Configurations)
	refs := extractNVDReferences(cve.References)

	publishedAt := parseNVDTimestamp(cve.Published)
	lastModified := parseNVDTimestamp(cve.LastModified)
	if lastModified.IsZero() {
		lastModified = publishedAt
	}

	title := buildNVDTitle(cveID, cve.CISAVulnerabilityName, desc)
	contentMD := buildNVDMarkdown(cveID, cve, desc, score, severity, vector, cwes, pkgs, refs)

	tags := []string{"nvd"}
	if status := strings.ToLower(strings.TrimSpace(cve.VulnStatus)); status != "" {
		tags = append(tags, "status:"+strings.ReplaceAll(status, " ", "_"))
	}

	rawCopy := make(json.RawMessage, len(raw))
	copy(rawCopy, raw)

	adv := collector.NormalizedAdvisory{
		ExternalID:       cveID,
		Region:           "US",
		Title:            title,
		Summary:          desc,
		ContentMarkdown:  contentMD,
		SourceURL:        nvdDetailURLPrefix + cveID,
		Severity:         string(severity),
		CVSSScore:        score,
		CVSSVector:       vector,
		Remediation:      strings.TrimSpace(cve.CISARequiredAction),
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           []string{cveID},
		ExtractCVEs:      false,
		AffectedPackages: pkgs,
		References:       refs,
		PublishedAt:      publishedAt,
		UpdatedAt:        lastModified,
		RawPayload:       rawCopy,
	}

	return adv, lastModified, true, nil
}

func extractEnglishDescription(descs []nvdLangString) string {
	var fallback string
	for _, d := range descs {
		val := strings.TrimSpace(d.Value)
		if val == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(d.Lang), "en") {
			return val
		}
		if fallback == "" {
			fallback = val
		}
	}
	return fallback
}

// extractBestCVSS selects CVSS in priority order: v3.1 -> v3.0 -> v4.0 -> v2.0.
// Within each version, Primary (especially nvd@nist.gov) is preferred over Secondary.
func extractBestCVSS(m nvdMetrics) (*float64, domain.Severity, string) {
	if best, ok := selectBestV3(m.CVSSMetricV31); ok {
		s := best.CVSSData.BaseScore
		return &s, normalizeSeverity(best.CVSSData.BaseSeverity, s), strings.TrimSpace(best.CVSSData.VectorString)
	}
	if best, ok := selectBestV3(m.CVSSMetricV30); ok {
		s := best.CVSSData.BaseScore
		return &s, normalizeSeverity(best.CVSSData.BaseSeverity, s), strings.TrimSpace(best.CVSSData.VectorString)
	}
	if best, ok := selectBestV4(m.CVSSMetricV40); ok {
		s := best.CVSSData.BaseScore
		return &s, normalizeSeverity(best.CVSSData.BaseSeverity, s), strings.TrimSpace(best.CVSSData.VectorString)
	}
	if best, ok := selectBestV2(m.CVSSMetricV2); ok {
		s := best.CVSSData.BaseScore
		return &s, normalizeSeverity(best.BaseSeverity, s), strings.TrimSpace(best.CVSSData.VectorString)
	}
	return nil, domain.SeverityUnknown, ""
}

func selectBestV3(metrics []nvdCVSSMetricV3) (nvdCVSSMetricV3, bool) {
	if len(metrics) == 0 {
		return nvdCVSSMetricV3{}, false
	}
	best := metrics[0]
	bestRank := cvssMetricRank(best.Type, best.Source)
	for _, m := range metrics[1:] {
		r := cvssMetricRank(m.Type, m.Source)
		if r < bestRank {
			best = m
			bestRank = r
		}
	}
	return best, true
}

func selectBestV4(metrics []nvdCVSSMetricV4) (nvdCVSSMetricV4, bool) {
	if len(metrics) == 0 {
		return nvdCVSSMetricV4{}, false
	}
	best := metrics[0]
	bestRank := cvssMetricRank(best.Type, best.Source)
	for _, m := range metrics[1:] {
		r := cvssMetricRank(m.Type, m.Source)
		if r < bestRank {
			best = m
			bestRank = r
		}
	}
	return best, true
}

func selectBestV2(metrics []nvdCVSSMetricV2) (nvdCVSSMetricV2, bool) {
	if len(metrics) == 0 {
		return nvdCVSSMetricV2{}, false
	}
	best := metrics[0]
	bestRank := cvssMetricRank(best.Type, best.Source)
	for _, m := range metrics[1:] {
		r := cvssMetricRank(m.Type, m.Source)
		if r < bestRank {
			best = m
			bestRank = r
		}
	}
	return best, true
}

func cvssMetricRank(metricType, source string) int {
	isPrimary := strings.EqualFold(strings.TrimSpace(metricType), "Primary")
	isNVD := strings.EqualFold(strings.TrimSpace(source), "nvd@nist.gov")
	switch {
	case isPrimary && isNVD:
		return 0
	case isPrimary:
		return 1
	case isNVD:
		return 2
	default:
		return 3
	}
}

func normalizeSeverity(raw string, score float64) domain.Severity {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "NONE" {
		return domain.SeverityInfo
	}
	sev := domain.Severity(upper)
	if sev.IsValid() && sev != domain.SeverityUnknown {
		return sev
	}
	return ingest.SeverityFromCVSS(score)
}

func extractNVDWeaknesses(weaknesses []nvdWeakness) []string {
	var raw []string
	for _, w := range weaknesses {
		for _, d := range w.Description {
			val := strings.TrimSpace(d.Value)
			if val == "" || strings.HasPrefix(strings.ToUpper(val), "NVD-CWE-") {
				continue
			}
			raw = append(raw, val)
		}
	}
	return ingest.NormalizeCWEIDs(raw...)
}

func extractNVDAffectedPackages(configs []nvdConfiguration) []collector.NormalizedAffectedPackage {
	seen := make(map[string]struct{})
	var pkgs []collector.NormalizedAffectedPackage

	for _, cfg := range configs {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				pkg, ok := buildAffectedPackageFromCPEMatch(m)
				if !ok {
					continue
				}
				key := fmt.Sprintf("%s|%s|%s|%s|%t|%s|%t|%s",
					pkg.VendorNorm, pkg.ProductNorm, pkg.CPE,
					pkg.VersionStart, pkg.VersionStartInclusive,
					pkg.VersionEnd, pkg.VersionEndInclusive,
					pkg.VersionScheme)
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				pkgs = append(pkgs, pkg)
			}
		}
	}

	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].VendorNorm != pkgs[j].VendorNorm {
			return pkgs[i].VendorNorm < pkgs[j].VendorNorm
		}
		if pkgs[i].ProductNorm != pkgs[j].ProductNorm {
			return pkgs[i].ProductNorm < pkgs[j].ProductNorm
		}
		if pkgs[i].CPE != pkgs[j].CPE {
			return pkgs[i].CPE < pkgs[j].CPE
		}
		if pkgs[i].VersionStart != pkgs[j].VersionStart {
			return pkgs[i].VersionStart < pkgs[j].VersionStart
		}
		return pkgs[i].VersionEnd < pkgs[j].VersionEnd
	})

	return pkgs
}

func extractNVDReferences(refs []nvdReference) []collector.NormalizedReference {
	seen := make(map[string]struct{}, len(refs))
	out := make([]collector.NormalizedReference, 0, len(refs))
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}

		tags := ingest.NormalizeTags(r.Tags)
		out = append(out, collector.NormalizedReference{
			URL:     u,
			RefType: inferNVDRefType(tags),
			Label:   strings.TrimSpace(r.Source),
			Tags:    tags,
		})
	}
	return out
}

func inferNVDRefType(tags []string) string {
	for _, t := range tags {
		lower := strings.ToLower(t)
		switch {
		case strings.Contains(lower, "patch"):
			return "patch"
		case strings.Contains(lower, "vendor advisory"):
			return "vendor_advisory"
		case strings.Contains(lower, "advisory"):
			return "advisory"
		case strings.Contains(lower, "exploit"):
			return "exploit"
		case strings.Contains(lower, "mitigation"):
			return "mitigation"
		}
	}
	return "reference"
}

func buildNVDTitle(cveID, vulnName, desc string) string {
	if name := strings.TrimSpace(vulnName); name != "" {
		return fmt.Sprintf("%s: %s", cveID, name)
	}
	if desc == "" {
		return cveID
	}
	// Take the first sentence (or first 140 runes) to keep titles concise for search & lists.
	snippet := desc
	if idx := strings.Index(snippet, ". "); idx > 0 && idx <= 140 {
		snippet = snippet[:idx]
	}
	runes := []rune(snippet)
	if len(runes) > 140 {
		snippet = strings.TrimSpace(string(runes[:137])) + "..."
	}
	return fmt.Sprintf("%s: %s", cveID, snippet)
}

func buildNVDMarkdown(
	cveID string,
	cve nvdCVE,
	desc string,
	score *float64,
	severity domain.Severity,
	vector string,
	cwes []string,
	pkgs []collector.NormalizedAffectedPackage,
	refs []collector.NormalizedReference,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", cveID)

	if desc != "" {
		b.WriteString("## Description\n\n")
		b.WriteString(desc)
		b.WriteString("\n\n")
	}

	b.WriteString("## Metadata\n\n")
	fmt.Fprintf(&b, "- **Severity**: %s\n", severity)
	if score != nil {
		fmt.Fprintf(&b, "- **CVSS Score**: %.1f\n", *score)
	}
	if vector != "" {
		fmt.Fprintf(&b, "- **CVSS Vector**: `%s`\n", vector)
	}
	if status := strings.TrimSpace(cve.VulnStatus); status != "" {
		fmt.Fprintf(&b, "- **NVD Status**: %s\n", status)
	}
	if len(cwes) > 0 {
		fmt.Fprintf(&b, "- **Weaknesses**: %s\n", strings.Join(cwes, ", "))
	}

	if len(pkgs) > 0 {
		b.WriteString("\n## Affected Configurations\n\n")
		for _, p := range pkgs {
			rangeDesc := formatVersionRange(p)
			if rangeDesc != "" {
				fmt.Fprintf(&b, "- `%s` (%s / %s, %s)\n", p.CPE, p.VendorNorm, p.ProductNorm, rangeDesc)
			} else {
				fmt.Fprintf(&b, "- `%s` (%s / %s)\n", p.CPE, p.VendorNorm, p.ProductNorm)
			}
		}
	}

	if len(refs) > 0 {
		b.WriteString("\n## References\n\n")
		for _, r := range refs {
			if len(r.Tags) > 0 {
				fmt.Fprintf(&b, "- %s (%s)\n", r.URL, strings.Join(r.Tags, ", "))
			} else {
				fmt.Fprintf(&b, "- %s\n", r.URL)
			}
		}
	}

	return strings.TrimSpace(b.String())
}

func formatVersionRange(p collector.NormalizedAffectedPackage) string {
	var parts []string
	if p.VersionStart != "" {
		op := ">"
		if p.VersionStartInclusive {
			op = ">="
		}
		parts = append(parts, op+" "+p.VersionStart)
	}
	if p.VersionEnd != "" {
		op := "<"
		if p.VersionEndInclusive {
			op = "<="
		}
		parts = append(parts, op+" "+p.VersionEnd)
	}
	return strings.Join(parts, ", ")
}

func parseNVDTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseCursorTime(cursor map[string]any) (time.Time, bool) {
	if cursor == nil {
		return time.Time{}, false
	}
	for _, key := range []string{CursorKeyLastModified, "lastModified"} {
		raw, ok := cursor[key]
		if !ok || raw == nil {
			continue
		}
		if s, ok := raw.(string); ok {
			if t := parseNVDTimestamp(s); !t.IsZero() {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func cloneCursor(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func getConfigString(cfg map[string]any, keys ...string) string {
	if cfg == nil {
		return ""
	}
	for _, k := range keys {
		if raw, ok := cfg[k]; ok {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}
