package twcert

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// Slug is the canonical Source slug for TWCERT/CC.
	Slug = "twcert"
	// DefaultFeedURL is the public zero-key TWCERT/CC TVN RSS feed URL.
	DefaultFeedURL = "https://www.twcert.org.tw/tw/rss-132-1.xml"
	// DefaultDetailTimeout bounds individual HTML detail page fetches for fault isolation.
	DefaultDetailTimeout = 15 * time.Second
	// CursorKeyLastPublishedAt stores the RFC3339 UTC watermark of the newest processed RSS item.
	CursorKeyLastPublishedAt = "last_published_at"
)

// DefaultRateLimit enforces polite scraping of TWCERT/CC (1 request per 2 seconds).
var DefaultRateLimit = collector.HostRateLimit{
	Requests: 1,
	Window:   2 * time.Second,
}

// Config configures the TWCERT/CC Collector. All fields are optional for zero-key operation.
type Config struct {
	FeedURL            string
	DetailTimeout      time.Duration
	DisableDetailFetch bool
	HTTPClient         *collector.RateLimitedHTTPClient
	Logger             *slog.Logger
}

// Collector fetches Taiwan Vulnerability Notes (TVN) from TWCERT/CC's RSS feed
// and enriches each item via a polite, rate-limited, fault-isolated HTML detail parser.
type Collector struct {
	feedURL            string
	detailTimeout      time.Duration
	disableDetailFetch bool
	httpClient         *collector.RateLimitedHTTPClient
	logger             *slog.Logger
}

var _ collector.Collector = (*Collector)(nil)

// New constructs a TWCERT/CC Collector with polite rate limiting (1 req / 2s) by default.
func New(cfg Config) *Collector {
	feedURL := strings.TrimSpace(cfg.FeedURL)
	if feedURL == "" {
		feedURL = DefaultFeedURL
	}

	detailTimeout := cfg.DetailTimeout
	if detailTimeout <= 0 {
		detailTimeout = DefaultDetailTimeout
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		limit := DefaultRateLimit
		hostLimits := map[string]collector.HostRateLimit{
			"www.twcert.org.tw": limit,
		}
		if u, err := url.Parse(feedURL); err == nil && u.Host != "" {
			hostLimits[u.Host] = limit
		}
		httpClient = collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{
			DefaultRateLimit: &limit,
			HostLimits:       hostLimits,
		})
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Collector{
		feedURL:            feedURL,
		detailTimeout:      detailTimeout,
		disableDetailFetch: cfg.DisableDetailFetch,
		httpClient:         httpClient,
		logger:             logger,
	}
}

// Slug returns the canonical Source slug ("twcert").
func (c *Collector) Slug() string {
	return Slug
}

// Metadata returns static Source capabilities and defaults for TWCERT/CC.
func (c *Collector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            Slug,
		Name:            "TWCERT/CC",
		Category:        "cert",
		Region:          "TW",
		Protocol:        "rss",
		DefaultCron:     "0 */30 * * * *",
		DefaultPriority: 30,
		Description:     "Taiwan Computer Emergency Response Team / Coordination Center (TWCERT/CC) TVN RSS feed and fault-isolated HTML advisory parser",
	}
}

// Fetch retrieves TWCERT/CC advisories from the TVN RSS feed and fault-isolated HTML detail pages.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := resolveConfigString(req.Config, "feed_url", "")
	if feedURL == "" {
		feedURL = resolveConfigString(req.Config, "base_url", c.feedURL)
	}

	body, _, _, err := c.httpClient.GetBytes(ctx, feedURL, map[string]string{
		"Accept": "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("twcert fetch RSS feed (%s): %w", feedURL, err)
	}

	items, err := parseRSS(body)
	if err != nil {
		return nil, nil, fmt.Errorf("twcert parse RSS feed (%s): %w", feedURL, err)
	}

	cursorTime := parseCursorTime(req.Cursor, CursorKeyLastPublishedAt)
	var untilTime time.Time
	if !req.Until.IsZero() {
		untilTime = req.Until.UTC()
	}

	var (
		advisories     []collector.NormalizedAdvisory
		seenIDs        = make(map[string]struct{})
		maxPublishedAt = cursorTime
	)

	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		pubTime := parseRSSTime(item.PubDate, item.DCDate)

		if !req.IsBackfill && req.Since.IsZero() && !cursorTime.IsZero() && !pubTime.IsZero() {
			if !pubTime.After(cursorTime) {
				continue
			}
		}
		if !req.Since.IsZero() && !pubTime.IsZero() && pubTime.Before(req.Since.UTC()) {
			continue
		}
		if !untilTime.IsZero() && !pubTime.IsZero() && pubTime.After(untilTime) {
			continue
		}

		var (
			detail        *parsedDetail
			detailStatus  = "skipped"
			detailWarning string
		)
		itemLink := resolveURL(feedURL, item.Link)

		if !c.disableDetailFetch && itemLink != "" {
			d, detailErr := c.fetchDetailSafely(ctx, itemLink)
			if detailErr != nil {
				// Respect parent context cancellation; isolate all other per-item detail errors.
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				detailStatus = "fallback"
				detailWarning = detailErr.Error()
				c.logger.Warn("twcert detail page fetch/parse failed; falling back to RSS item",
					"link", itemLink,
					"title", item.Title,
					"error", detailErr,
				)
			} else {
				detail = d
				detailStatus = "enriched"
			}
		}

		adv, ok := buildAdvisory(item, itemLink, pubTime, detail, detailStatus, detailWarning)
		if !ok {
			continue
		}

		if _, dup := seenIDs[adv.ExternalID]; dup {
			continue
		}
		seenIDs[adv.ExternalID] = struct{}{}
		advisories = append(advisories, adv)

		if pubTime.After(maxPublishedAt) {
			maxPublishedAt = pubTime
		}
	}

	nextCursor := cloneCursor(req.Cursor)
	if !maxPublishedAt.IsZero() {
		nextCursor[CursorKeyLastPublishedAt] = maxPublishedAt.UTC().Format(time.RFC3339)
	}

	return advisories, nextCursor, nil
}

// fetchDetailSafely fetches and parses a single TWCERT/CC HTML advisory page under a bounded timeout
// and panic recovery so individual page errors never abort the feed run.
func (c *Collector) fetchDetailSafely(ctx context.Context, pageURL string) (detail *parsedDetail, err error) {
	defer func() {
		if r := recover(); r != nil {
			detail = nil
			err = fmt.Errorf("detail parser panic for %s: %v", pageURL, r)
		}
	}()

	itemCtx, cancel := context.WithTimeout(ctx, c.detailTimeout)
	defer cancel()

	body, _, _, fetchErr := c.httpClient.GetBytes(itemCtx, pageURL, map[string]string{
		"Accept":          "text/html, application/xhtml+xml;q=0.9, */*;q=0.8",
		"Accept-Language": "zh-TW,zh;q=0.9,en;q=0.5",
	})
	if fetchErr != nil {
		return nil, fmt.Errorf("fetch detail %s: %w", pageURL, fetchErr)
	}

	parsed, parseErr := parseDetailHTML(body, pageURL)
	if parseErr != nil {
		return nil, fmt.Errorf("parse detail HTML %s: %w", pageURL, parseErr)
	}
	return parsed, nil
}

func buildAdvisory(
	item rssItem,
	itemLink string,
	pubTime time.Time,
	detail *parsedDetail,
	detailStatus string,
	detailWarning string,
) (collector.NormalizedAdvisory, bool) {
	title := strings.TrimSpace(item.Title)
	if title == "" && detail != nil {
		title = strings.TrimSpace(detail.Title)
	}

	rssDescClean := cleanRSSDescription(item.Description)

	// ExternalID priority: TVN ID (from RSS title/link/guid or detail page) -> canonical link slug -> guid.
	externalID := extractTVNID(title, itemLink, item.GUID, rssDescClean)
	if externalID == "" && detail != nil {
		externalID = detail.TVNID
	}
	if externalID == "" {
		externalID = fallbackExternalIDFromLink(itemLink, item.GUID)
	}
	if externalID == "" {
		return collector.NormalizedAdvisory{}, false
	}

	if title == "" {
		title = externalID
	}

	// Combine CVE IDs from RSS title/description and HTML detail page.
	cveInputs := []string{title, rssDescClean}
	if detail != nil {
		cveInputs = append(cveInputs, detail.CVEIDs...)
		cveInputs = append(cveInputs, detail.BodyMarkdown)
	}
	cveIDs := ingest.ExtractCVEIDs(cveInputs...)
	if len(cveIDs) == 0 {
		cveIDs = nil
	}

	// Build summary, markdown, remediation, CVSS, affected packages, and references.
	summary := rssDescClean
	if summary == "" && detail != nil {
		summary = detail.Summary
	}
	if summary == "" {
		summary = title
	}
	summary = truncateRunes(summary, 500)

	var (
		contentMarkdown  string
		remediation      string
		cvssScore        *float64
		cvssVector       string
		severity         = string(domain.SeverityUnknown)
		cwes             []string
		affectedPackages []collector.NormalizedAffectedPackage
		refs             []collector.NormalizedReference
	)

	if detail != nil {
		remediation = detail.Remediation
		cvssScore = detail.CVSSScore
		cvssVector = detail.CVSSVector
		severity = detail.Severity
		cwes = detail.CWEs
		affectedPackages = detail.AffectedPackages
		refs = detail.References
		contentMarkdown = buildEnrichedMarkdown(externalID, title, itemLink, cveIDs, detail)
	} else {
		contentMarkdown = buildFallbackMarkdown(externalID, title, summary, itemLink, cveIDs, detailWarning)
	}

	if severity == "" {
		severity = string(domain.SeverityUnknown)
	}
	if severity == string(domain.SeverityUnknown) && cvssScore != nil {
		severity = string(ingest.SeverityFromCVSS(*cvssScore))
	}

	refs = ensureSourceReference(refs, itemLink, externalID)

	tags := []string{"lang:zh-TW"}
	if strings.HasPrefix(strings.ToUpper(externalID), "TVN-") {
		tags = append(tags, "tvn")
	}
	for _, cat := range item.Categories {
		if c := strings.TrimSpace(cat); c != "" {
			tags = append(tags, c)
		}
	}
	tags = ingest.NormalizeTags(tags)

	rawObj := map[string]any{
		"rss_title":       item.Title,
		"rss_link":        itemLink,
		"rss_guid":        item.GUID,
		"rss_pub_date":    item.PubDate,
		"rss_description": item.Description,
		"detail_status":   detailStatus,
	}
	if detailWarning != "" {
		rawObj["detail_warning"] = detailWarning
	}
	if detail != nil && detail.TVNID != "" {
		rawObj["tvn_id"] = detail.TVNID
	}
	rawPayload, _ := json.Marshal(rawObj)

	adv := collector.NormalizedAdvisory{
		ExternalID:       externalID,
		Region:           "TW",
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  contentMarkdown,
		SourceURL:        itemLink,
		Severity:         severity,
		CVSSScore:        cvssScore,
		CVSSVector:       cvssVector,
		Remediation:      remediation,
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		ExtractCVEs:      false,
		AffectedPackages: affectedPackages,
		References:       refs,
		PublishedAt:      pubTime,
		UpdatedAt:        pubTime,
		RawPayload:       rawPayload,
	}

	return adv, true
}

func buildEnrichedMarkdown(externalID, title, sourceURL string, cveIDs []string, detail *parsedDetail) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)

	b.WriteString("## 資安通報摘要\n\n")
	fmt.Fprintf(&b, "- **編號**: %s\n", externalID)
	if len(cveIDs) > 0 {
		fmt.Fprintf(&b, "- **CVE**: %s\n", strings.Join(cveIDs, ", "))
	} else {
		b.WriteString("- **CVE**: 尚未指派 (Pre-CVE Advisory)\n")
	}
	if detail.CVSSScore != nil {
		fmt.Fprintf(&b, "- **CVSS**: %.1f (%s)\n", *detail.CVSSScore, detail.Severity)
	}
	if detail.CVSSVector != "" {
		fmt.Fprintf(&b, "- **CVSS 向量**: `%s`\n", detail.CVSSVector)
	}
	if sourceURL != "" {
		fmt.Fprintf(&b, "- **原始連結**: %s\n", sourceURL)
	}

	if detail.BodyMarkdown != "" {
		b.WriteString("\n## 詳細內容\n\n")
		b.WriteString(detail.BodyMarkdown)
		b.WriteString("\n")
	}

	if detail.Remediation != "" && !strings.Contains(detail.BodyMarkdown, detail.Remediation) {
		b.WriteString("\n## 修補建議\n\n")
		b.WriteString(detail.Remediation)
		b.WriteString("\n")
	}

	return strings.TrimSpace(b.String())
}

func buildFallbackMarkdown(externalID, title, summary, sourceURL string, cveIDs []string, warning string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)

	b.WriteString("## 資安通報摘要\n\n")
	fmt.Fprintf(&b, "- **編號**: %s\n", externalID)
	if len(cveIDs) > 0 {
		fmt.Fprintf(&b, "- **CVE**: %s\n", strings.Join(cveIDs, ", "))
	} else {
		b.WriteString("- **CVE**: 尚未指派 (Pre-CVE Advisory)\n")
	}
	if sourceURL != "" {
		fmt.Fprintf(&b, "- **原始連結**: %s\n", sourceURL)
	}

	if summary != "" {
		b.WriteString("\n## 內容摘錄\n\n")
		b.WriteString(summary)
		b.WriteString("\n")
	}

	if warning != "" {
		b.WriteString("\n> 注意：詳細網頁擷取失敗，已自動回退使用 RSS 摘要資訊。\n")
	}

	return strings.TrimSpace(b.String())
}

func ensureSourceReference(refs []collector.NormalizedReference, sourceURL, externalID string) []collector.NormalizedReference {
	if sourceURL == "" {
		return refs
	}
	for _, r := range refs {
		if r.URL == sourceURL {
			return refs
		}
	}
	return append(refs, collector.NormalizedReference{
		URL:     sourceURL,
		RefType: "advisory",
		Label:   "TWCERT/CC " + externalID,
	})
}

func resolveURL(baseStr, rawRef string) string {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return ""
	}
	parsedRef, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	if parsedRef.IsAbs() {
		if parsedRef.Scheme == "http" || parsedRef.Scheme == "https" {
			return parsedRef.String()
		}
		return ""
	}
	base, err := url.Parse(baseStr)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(parsedRef)
	if resolved.Scheme == "http" || resolved.Scheme == "https" {
		return resolved.String()
	}
	return ""
}

func parseCursorTime(cursor map[string]any, key string) time.Time {
	if len(cursor) == 0 {
		return time.Time{}
	}
	raw, ok := cursor[key]
	if !ok || raw == nil {
		return time.Time{}
	}
	s, ok := raw.(string)
	if !ok {
		return time.Time{}
	}
	return parseRSSTime(s)
}

func resolveConfigString(cfg map[string]any, key, fallback string) string {
	if len(cfg) == 0 {
		return fallback
	}
	if v, ok := cfg[key]; ok {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return fallback
}

func cloneCursor(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}
