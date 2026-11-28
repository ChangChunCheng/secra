package f5

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/collector/generic"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// Slug is the canonical Source slug for F5 Security Advisories.
	Slug = "f5"
	// DefaultFeedURL is F5's public zero-key Security Advisories feed URL.
	DefaultFeedURL = "https://my.f5.com/manage/s/rss/security-advisories"
	// DefaultCron is the default polling schedule for F5 Security Advisories.
	DefaultCron = "0 0 */2 * * *"
	// DefaultPriority ranks Vendor/CNA advisories highest for Canonical Score precedence.
	DefaultPriority = 10
)

// Config configures the F5 Security Advisories Collector.
type Config struct {
	FeedURL         string
	MaxItems        int
	SkipDetailFetch bool
}

// DetailAdvisory holds structured fields extracted from an F5 K-article HTML page.
type DetailAdvisory struct {
	ArticleID        string
	Title            string
	Summary          string
	ContentMarkdown  string
	Severity         string
	CVSSScore        *float64
	CVSSVector       string
	CVEIDs           []string
	CWEs             []string
	AffectedPackages []collector.NormalizedAffectedPackage
	Remediation      string
	References       []collector.NormalizedReference
	PublishedAt      time.Time
	UpdatedAt        time.Time
}

// Collector ingests F5 Security Advisories via feed + polite isolated K-article detail parsing.
type Collector struct {
	client *collector.RateLimitedHTTPClient
	cfg    Config
	meta   collector.SourceMetadata
}

// New constructs an F5 Security Advisories Collector.
func New(client *collector.RateLimitedHTTPClient, cfg Config) *Collector {
	httpClient := generic.EnsureHTTPClient(client)
	feedURL := strings.TrimSpace(cfg.FeedURL)
	if feedURL == "" {
		feedURL = DefaultFeedURL
	}
	maxItems := cfg.MaxItems
	if maxItems <= 0 {
		maxItems = generic.DefaultMaxItems
	}

	resolved := Config{
		FeedURL:         feedURL,
		MaxItems:        maxItems,
		SkipDetailFetch: cfg.SkipDetailFetch,
	}

	return &Collector{
		client: httpClient,
		cfg:    resolved,
		meta: collector.SourceMetadata{
			Slug:            Slug,
			Name:            "F5 Security Advisories",
			Category:        "vendor",
			Region:          "GLOBAL",
			Protocol:        generic.ProtocolRSS,
			DefaultCron:     DefaultCron,
			DefaultPriority: DefaultPriority,
			Description:     "F5 Security Advisories feed with polite rate-limited K-article detail parser for BIG-IP and NGINX",
		},
	}
}

// Slug implements collector.Collector.
func (c *Collector) Slug() string { return c.meta.Slug }

// Metadata implements collector.Collector.
func (c *Collector) Metadata() collector.SourceMetadata { return c.meta }

// Fetch implements collector.Collector.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := generic.ConfigString(req.Config, "feed_url", "url")
	if feedURL == "" {
		feedURL = c.cfg.FeedURL
	}
	maxItems := c.cfg.MaxItems
	if v, ok := generic.ConfigInt(req.Config, "max_items"); ok && v > 0 {
		maxItems = v
	}
	skipDetail := c.cfg.SkipDetailFetch
	if v, ok := generic.ConfigBool(req.Config, "skip_detail_fetch"); ok {
		skipDetail = v
	}

	rawFeed, _, _, err := c.client.GetBytes(ctx, feedURL, map[string]string{
		"Accept": "application/rss+xml, application/atom+xml, application/json, application/xml, text/xml;q=0.9, */*;q=0.8",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("fetch F5 Security Advisories feed %s: %w", feedURL, err)
	}

	items, err := parseF5Feed(rawFeed)
	if err != nil {
		return nil, nil, fmt.Errorf("parse F5 Security Advisories feed %s: %w", feedURL, err)
	}

	sort.SliceStable(items, func(i, j int) bool {
		return itemTimestamp(items[i]).After(itemTimestamp(items[j]))
	})

	lastCursorTS, seenGUIDs := generic.LoadCursorState(req.Cursor)
	maxTS := lastCursorTS
	advisories := make([]collector.NormalizedAdvisory, 0, len(items))

	for _, item := range items {
		if len(advisories) >= maxItems {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		itemTS := itemTimestamp(item)
		if !req.Since.IsZero() && !itemTS.IsZero() && itemTS.Before(req.Since.UTC()) {
			continue
		}
		if !req.Until.IsZero() && !itemTS.IsZero() && itemTS.After(req.Until.UTC()) {
			continue
		}

		link := generic.ResolveURL(feedURL, item.Link)
		kID := extractKArticleID(item.GUID, link, item.Title, item.Summary)
		guid := kID
		if guid == "" {
			guid = strings.TrimSpace(item.GUID)
		}
		if guid == "" {
			guid = link
		}

		if !req.IsBackfill && guid != "" {
			if _, seen := seenGUIDs[guid]; seen {
				continue
			}
			if !lastCursorTS.IsZero() && !itemTS.IsZero() && itemTS.Before(lastCursorTS) {
				continue
			}
		}

		adv := c.buildAdvisory(ctx, item, link, kID, skipDetail)
		advisories = append(advisories, adv)

		if guid != "" {
			seenGUIDs[guid] = struct{}{}
		}
		if adv.ExternalID != "" {
			seenGUIDs[adv.ExternalID] = struct{}{}
		}
		if itemTS.After(maxTS) {
			maxTS = itemTS
		}
	}

	nextCursor := generic.BuildCursorState(maxTS, seenGUIDs, generic.DefaultMaxSeenGUIDs)
	return advisories, nextCursor, nil
}

func (c *Collector) buildAdvisory(ctx context.Context, item generic.FeedItem, link, kID string, skipDetail bool) collector.NormalizedAdvisory {
	feedTitle := strings.Join(strings.Fields(generic.HTMLToMarkdown(item.Title)), " ")
	feedSummary := generic.HTMLToMarkdown(item.Summary)
	feedContent := generic.HTMLToMarkdown(item.Content)
	if feedContent == "" {
		feedContent = feedSummary
	}

	extID := kID
	if extID == "" {
		extID = strings.TrimSpace(item.GUID)
	}
	if extID == "" {
		extID = link
	}

	adv := collector.NormalizedAdvisory{
		ExternalID:      extID,
		Region:          "GLOBAL",
		Title:           feedTitle,
		Summary:         generic.TruncateSummary(feedSummary, 500),
		ContentMarkdown: feedContent,
		SourceURL:       link,
		Severity:        string(domain.SeverityUnknown),
		Tags:            generic.MergeTags([]string{"f5", "vendor"}, item.Categories),
		CVEIDs:          ingest.ExtractCVEIDs(feedTitle, feedSummary, feedContent),
		ExtractCVEs:     true,
		PublishedAt:     item.PublishedAt,
		UpdatedAt:       item.UpdatedAt,
	}
	if adv.PublishedAt.IsZero() && !adv.UpdatedAt.IsZero() {
		adv.PublishedAt = adv.UpdatedAt
	}
	if adv.UpdatedAt.IsZero() && !adv.PublishedAt.IsZero() {
		adv.UpdatedAt = adv.PublishedAt
	}
	if link != "" {
		adv.References = []collector.NormalizedReference{
			{URL: link, RefType: "advisory", Label: feedTitle},
		}
	}

	rawEnvelope := map[string]any{
		"feed_item": item,
	}

	// Polite, fault-isolated K-article detail fetch and parsing.
	if !skipDetail && link != "" {
		detailBytes, _, _, err := c.client.GetBytes(ctx, link, map[string]string{
			"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
		})
		if err != nil {
			adv.Tags = generic.MergeTags(adv.Tags, []string{"detail-fetch-fallback"})
			rawEnvelope["detail_error"] = err.Error()
		} else {
			detail := ParseKArticleDetail(detailBytes, link)
			adv = mergeDetailIntoAdvisory(adv, detail)
			rawEnvelope["detail_parsed"] = true
		}
	}

	if len(adv.CVEIDs) == 0 {
		adv.CVEIDs = nil
	}

	rawJSON, _ := json.Marshal(rawEnvelope)
	adv.RawPayload = rawJSON
	return adv
}

func mergeDetailIntoAdvisory(adv collector.NormalizedAdvisory, d DetailAdvisory) collector.NormalizedAdvisory {
	if d.ArticleID != "" {
		adv.ExternalID = d.ArticleID
	}
	if d.Title != "" && adv.Title == "" {
		adv.Title = d.Title
	}
	if d.Summary != "" {
		adv.Summary = d.Summary
	}
	if d.ContentMarkdown != "" {
		adv.ContentMarkdown = d.ContentMarkdown
	}
	if d.CVSSScore != nil {
		v := *d.CVSSScore
		adv.CVSSScore = &v
	}
	if d.CVSSVector != "" {
		adv.CVSSVector = d.CVSSVector
	}
	if d.Severity != "" {
		adv.Severity = d.Severity
	} else if adv.CVSSScore != nil {
		adv.Severity = generic.SeverityFromCVSS(*adv.CVSSScore)
	}
	if len(d.CVEIDs) > 0 {
		combined := append([]string{}, adv.CVEIDs...)
		combined = append(combined, d.CVEIDs...)
		adv.CVEIDs = ingest.NormalizeCVEIDs(combined, false)
	}
	if len(d.CWEs) > 0 {
		adv.CWEs = ingest.NormalizeCWEIDs(d.CWEs...)
	}
	if len(d.AffectedPackages) > 0 {
		adv.AffectedPackages = generic.DedupeAffectedPackages(d.AffectedPackages)
	}
	if d.Remediation != "" {
		adv.Remediation = d.Remediation
	}
	if len(d.References) > 0 {
		adv.References = generic.DedupeReferences(append(adv.References, d.References...))
	}
	if adv.PublishedAt.IsZero() && !d.PublishedAt.IsZero() {
		adv.PublishedAt = d.PublishedAt
	}
	if !d.UpdatedAt.IsZero() && d.UpdatedAt.After(adv.UpdatedAt) {
		adv.UpdatedAt = d.UpdatedAt
	}
	return adv
}

// parseF5Feed supports standard RSS 2.0 / Atom XML feeds as well as JSON feed arrays/objects.
func parseF5Feed(raw []byte) ([]generic.FeedItem, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		return parseF5JSONFeed(trimmed)
	}
	return generic.ParseFeed(raw)
}

type f5JSONEntry struct {
	ID          string   `json:"id"`
	ArticleID   string   `json:"article_id"`
	Title       string   `json:"title"`
	URL         string   `json:"url"`
	Link        string   `json:"link"`
	Summary     string   `json:"summary"`
	Description string   `json:"description"`
	Published   string   `json:"published"`
	Updated     string   `json:"updated"`
	Tags        []string `json:"tags"`
}

func parseF5JSONFeed(raw []byte) ([]generic.FeedItem, error) {
	var entries []f5JSONEntry
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
	} else {
		var wrapper struct {
			Items      []f5JSONEntry `json:"items"`
			Advisories []f5JSONEntry `json:"advisories"`
			Entries    []f5JSONEntry `json:"entries"`
		}
		if err := json.Unmarshal(raw, &wrapper); err != nil {
			return nil, err
		}
		entries = wrapper.Items
		if len(entries) == 0 {
			entries = wrapper.Advisories
		}
		if len(entries) == 0 {
			entries = wrapper.Entries
		}
	}

	out := make([]generic.FeedItem, 0, len(entries))
	for _, e := range entries {
		guid := strings.TrimSpace(e.ArticleID)
		if guid == "" {
			guid = strings.TrimSpace(e.ID)
		}
		link := strings.TrimSpace(e.URL)
		if link == "" {
			link = strings.TrimSpace(e.Link)
		}
		summary := strings.TrimSpace(e.Summary)
		if summary == "" {
			summary = strings.TrimSpace(e.Description)
		}
		pubTS, _ := generic.ParseTimestamp(e.Published)
		updTS, _ := generic.ParseTimestamp(e.Updated)
		if pubTS.IsZero() {
			pubTS = updTS
		}
		if updTS.IsZero() {
			updTS = pubTS
		}
		out = append(out, generic.FeedItem{
			GUID:        guid,
			Title:       strings.TrimSpace(e.Title),
			Link:        link,
			Summary:     summary,
			Content:     summary,
			PublishedAt: pubTS,
			UpdatedAt:   updTS,
			Categories:  e.Tags,
		})
	}
	return out, nil
}

// --- F5 K-Article HTML Detail Parser ---

var (
	reKArticleID   = regexp.MustCompile(`(?i)\b(K\d{5,10})\b`)
	reCVSSVector   = regexp.MustCompile(`CVSS:3\.[01]/[A-Za-z0-9:/._-]+|CVSS:4\.0/[A-Za-z0-9:/._-]+`)
	reCVSSScore    = regexp.MustCompile(`(?i)CVSS(?:\s+v?[34](?:\.[01])?)?\s*(?:base\s*)?score\s*[:\-]?\s*([0-9]+(?:\.[0-9]+)?)`)
	reSeverityLine = regexp.MustCompile(`(?i)(?:Severity|CVSS\s+rating|Impact)\s*[:\-]?\s*(Critical|High|Medium|Low|Informational|Info)\b`)
	reTitleTag     = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reH1Tag        = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
	reTable        = regexp.MustCompile(`(?is)<table\b[^>]*>(.*?)</table>`)
	reTR           = regexp.MustCompile(`(?is)<tr\b[^>]*>(.*?)</tr>`)
	reCell         = regexp.MustCompile(`(?is)<t[hd]\b[^>]*>(.*?)</t[hd]>`)
	reHref         = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>(.*?)</a>`)
	reStripTags    = regexp.MustCompile(`(?s)<[^>]+>`)
	reSectionHead  = regexp.MustCompile(`(?im)^#{1,4}\s*(.+?)\s*$`)

	// Matches version ranges such as "17.1.0 - 17.1.1", "16.1.0 through 16.1.4", or "R31 - R31 P1".
	reF5VersionRange = regexp.MustCompile(`(?i)(R?\d+(?:\.\d+)*(?:\s*P\d+)?)\s*(?:-|–|to|through)\s*(R?\d+(?:\.\d+)*(?:\s*P\d+)?)`)
	reF5VersionToken = regexp.MustCompile(`(?i)\b(R\d+(?:\s*P\d+)?|\d+\.\d+(?:\.\d+)*(?:\s*P\d+)?)\b`)
	reF5ProductHint  = regexp.MustCompile(`(?i)\b(BIG-IP(?:\s+(?:LTM|APM|ASM|AFM|DNS|GTM|PEM|CGNAT|Advanced\s+WAF|AAM|Analytics|DDOS|FPS))?|BIG-IQ(?:\s+Centralized\s+Management)?|NGINX\s+Plus|NGINX\s+App\s+Protect(?:\s+(?:WAF|DoS))?|NGINX\s+Ingress\s+Controller|NGINX\s+Instance\s+Manager|NGINX\s+Management\s+Suite|NGINX\s+Open\s+Source|NGINX|F5OS-[AC]|VELOS|rSeries|Traffix\s+SDC)\b`)
)

// ParseKArticleDetail parses an F5 K-article HTML page into structured advisory metadata,
// CVSS/severity, CVEs, BIG-IP / NGINX affected & fixed versions, and mitigations.
func ParseKArticleDetail(rawHTML []byte, pageURL string) DetailAdvisory {
	htmlStr := string(rawHTML)
	md := generic.HTMLToMarkdown(htmlStr)
	plain := cleanHTMLText(htmlStr)

	detail := DetailAdvisory{
		ArticleID:       extractKArticleID(pageURL, plain),
		ContentMarkdown: md,
		CVEIDs:          ingest.ExtractCVEIDs(plain),
		CWEs:            ingest.NormalizeCWEIDs(plain),
	}

	if m := reH1Tag.FindStringSubmatch(htmlStr); len(m) == 2 {
		detail.Title = cleanHTMLText(m[1])
	}
	if detail.Title == "" {
		if m := reTitleTag.FindStringSubmatch(htmlStr); len(m) == 2 {
			detail.Title = cleanHTMLText(m[1])
		}
	}

	if vec := reCVSSVector.FindString(plain); vec != "" {
		detail.CVSSVector = vec
	}
	if m := reCVSSScore.FindStringSubmatch(plain); len(m) == 2 {
		if sc, err := strconv.ParseFloat(m[1], 64); err == nil && sc >= 0 && sc <= 10 {
			detail.CVSSScore = &sc
		}
	}
	if m := reSeverityLine.FindStringSubmatch(plain); len(m) == 2 {
		detail.Severity = generic.NormalizeSeverity(m[1])
	}
	if detail.Severity == "" && detail.CVSSScore != nil {
		detail.Severity = generic.SeverityFromCVSS(*detail.CVSSScore)
	}

	sections := splitMarkdownSections(md)
	if desc := firstNonEmptySection(sections, "description", "summary", "impact"); desc != "" {
		detail.Summary = generic.TruncateSummary(desc, 500)
	}
	if detail.Summary == "" {
		detail.Summary = generic.TruncateSummary(md, 500)
	}

	var remParts []string
	if rec := firstNonEmptySection(sections, "recommended actions", "remediation", "security advisory recommended actions"); rec != "" {
		remParts = append(remParts, rec)
	}
	if mit := firstNonEmptySection(sections, "mitigation", "workaround", "workarounds"); mit != "" {
		remParts = append(remParts, "Mitigation:\n"+mit)
	}
	detail.Remediation = strings.Join(remParts, "\n\n")

	pkgs := parseF5ProductTables(htmlStr)
	if len(pkgs) == 0 {
		pkgs = parseF5ProseProducts(md)
	}
	detail.AffectedPackages = generic.DedupeAffectedPackages(pkgs)
	detail.References = extractF5References(htmlStr, pageURL)

	return detail
}

func parseF5ProductTables(htmlStr string) []collector.NormalizedAffectedPackage {
	var pkgs []collector.NormalizedAffectedPackage
	tables := reTable.FindAllStringSubmatch(htmlStr, -1)
	for _, tbl := range tables {
		rows := reTR.FindAllStringSubmatch(tbl[1], -1)
		if len(rows) < 2 {
			continue
		}
		headers := extractCells(rows[0][1])
		prodCol, vulnCol, fixCol := locateF5TableColumns(headers)
		if prodCol < 0 || vulnCol < 0 {
			continue
		}

		lastProduct := ""
		for _, row := range rows[1:] {
			cells := extractCells(row[1])
			if len(cells) == 0 {
				continue
			}
			var prodText, vulnText, fixText string
			if prodCol < len(cells) {
				prodText = strings.TrimSpace(cells[prodCol])
			}
			if prodText == "" {
				// F5 tables often omit repeated product names across branch rows (rowspan).
				prodText = lastProduct
			} else {
				lastProduct = prodText
			}
			if vulnCol < len(cells) {
				vulnText = strings.TrimSpace(cells[vulnCol])
			}
			if fixCol >= 0 && fixCol < len(cells) {
				fixText = strings.TrimSpace(cells[fixCol])
			}

			if isNotVulnerableText(vulnText) {
				continue
			}

			productNorm := normalizeF5Product(prodText)
			if productNorm == "" {
				continue
			}

			rowPkgs := buildF5PackagesFromCells(productNorm, vulnText, fixText)
			pkgs = append(pkgs, rowPkgs...)
		}
	}
	return pkgs
}

func locateF5TableColumns(headers []string) (prodCol, vulnCol, fixCol int) {
	prodCol, vulnCol, fixCol = -1, -1, -1
	for i, h := range headers {
		low := strings.ToLower(strings.TrimSpace(h))
		switch {
		case strings.Contains(low, "product"):
			prodCol = i
		case strings.Contains(low, "vulnerable") || strings.Contains(low, "affected"):
			vulnCol = i
		case strings.Contains(low, "fix") || strings.Contains(low, "resolved") || strings.Contains(low, "introduced"):
			fixCol = i
		}
	}
	return prodCol, vulnCol, fixCol
}

func buildF5PackagesFromCells(productNorm, vulnText, fixText string) []collector.NormalizedAffectedPackage {
	fixedVer := extractF5FixedVersion(fixText)

	ranges := reF5VersionRange.FindAllStringSubmatch(vulnText, -1)
	if len(ranges) > 0 {
		out := make([]collector.NormalizedAffectedPackage, 0, len(ranges))
		for _, r := range ranges {
			out = append(out, collector.NormalizedAffectedPackage{
				VendorNorm:            "f5",
				ProductNorm:           productNorm,
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          normalizeF5Version(r[1]),
				VersionStartInclusive: true,
				VersionEnd:            normalizeF5Version(r[2]),
				VersionEndInclusive:   true,
				FixedVersion:          fixedVer,
			})
		}
		return out
	}

	if tokens := reF5VersionToken.FindAllString(vulnText, -1); len(tokens) > 0 {
		out := make([]collector.NormalizedAffectedPackage, 0, len(tokens))
		for _, tok := range tokens {
			v := normalizeF5Version(tok)
			out = append(out, collector.NormalizedAffectedPackage{
				VendorNorm:            "f5",
				ProductNorm:           productNorm,
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          v,
				VersionStartInclusive: true,
				VersionEnd:            v,
				VersionEndInclusive:   true,
				FixedVersion:          fixedVer,
			})
		}
		return out
	}

	return []collector.NormalizedAffectedPackage{{
		VendorNorm:    "f5",
		ProductNorm:   productNorm,
		VersionScheme: domain.VersionSchemeVendor,
		FixedVersion:  fixedVer,
	}}
}

func parseF5ProseProducts(md string) []collector.NormalizedAffectedPackage {
	seen := make(map[string]struct{})
	var pkgs []collector.NormalizedAffectedPackage
	for _, m := range reF5ProductHint.FindAllString(md, -1) {
		norm := normalizeF5Product(m)
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		pkgs = append(pkgs, collector.NormalizedAffectedPackage{
			VendorNorm:    "f5",
			ProductNorm:   norm,
			VersionScheme: domain.VersionSchemeVendor,
		})
	}
	return pkgs
}

func extractF5FixedVersion(fixText string) string {
	low := strings.ToLower(strings.TrimSpace(fixText))
	if low == "" || low == "none" || low == "n/a" || strings.Contains(low, "not applicable") || strings.Contains(low, "no fix") {
		return ""
	}
	if m := reF5VersionToken.FindString(fixText); m != "" {
		return normalizeF5Version(m)
	}
	return ""
}

func normalizeF5Version(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
}

func normalizeF5Product(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip "(all modules)" or parenthetical suffixes cleanly so "BIG-IP (all modules)" -> "big-ip".
	if idx := strings.Index(s, "("); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return generic.NormalizeIdentifier(s)
}

func isNotVulnerableText(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	return low == "" ||
		low == "none" ||
		low == "n/a" ||
		strings.Contains(low, "not affected") ||
		strings.Contains(low, "not vulnerable") ||
		strings.Contains(low, "unaffected")
}

func extractKArticleID(texts ...string) string {
	for _, txt := range texts {
		if m := reKArticleID.FindStringSubmatch(txt); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

func extractCells(rowHTML string) []string {
	matches := reCell.FindAllStringSubmatch(rowHTML, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, cleanHTMLText(m[1]))
	}
	return out
}

func cleanHTMLText(raw string) string {
	s := reStripTags.ReplaceAllString(raw, " ")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

func splitMarkdownSections(md string) map[string]string {
	sections := make(map[string]string)
	lines := strings.Split(md, "\n")
	curKey := "_preamble"
	var buf []string

	flush := func() {
		body := strings.TrimSpace(strings.Join(buf, "\n"))
		if body != "" {
			if existing := sections[curKey]; existing != "" {
				sections[curKey] = existing + "\n\n" + body
			} else {
				sections[curKey] = body
			}
		}
		buf = nil
	}

	for _, line := range lines {
		if m := reSectionHead.FindStringSubmatch(line); len(m) == 2 {
			flush()
			curKey = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(m[1], ":")))
			continue
		}
		buf = append(buf, line)
	}
	flush()
	return sections
}

func firstNonEmptySection(sections map[string]string, names ...string) string {
	for _, name := range names {
		if val := strings.TrimSpace(sections[name]); val != "" {
			return val
		}
		for k, v := range sections {
			if strings.Contains(k, name) && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func extractF5References(htmlStr, pageURL string) []collector.NormalizedReference {
	var refs []collector.NormalizedReference
	for _, m := range reHref.FindAllStringSubmatch(htmlStr, -1) {
		href := strings.TrimSpace(m[1])
		if href == "" {
			href = strings.TrimSpace(m[2])
		}
		if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(strings.ToLower(href), "javascript:") || strings.HasPrefix(strings.ToLower(href), "mailto:") {
			continue
		}
		resolved := generic.ResolveURL(pageURL, href)
		if !strings.HasPrefix(strings.ToLower(resolved), "http://") && !strings.HasPrefix(strings.ToLower(resolved), "https://") {
			continue
		}
		label := cleanHTMLText(m[3])
		refType := "external"
		if strings.Contains(strings.ToLower(resolved), "f5.com") {
			refType = "advisory"
		}
		refs = append(refs, collector.NormalizedReference{
			URL:     resolved,
			RefType: refType,
			Label:   label,
		})
	}
	return generic.DedupeReferences(refs)
}

func itemTimestamp(item generic.FeedItem) time.Time {
	if !item.UpdatedAt.IsZero() {
		return item.UpdatedAt.UTC()
	}
	return item.PublishedAt.UTC()
}
