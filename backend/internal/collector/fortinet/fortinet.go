package fortinet

import (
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
	// Slug is the canonical Source slug for Fortinet PSIRT Advisories.
	Slug = "fortinet"
	// DefaultFeedURL is Fortinet's public zero-key PSIRT RSS feed.
	DefaultFeedURL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
	// DefaultCron is the default polling schedule for Fortinet PSIRT advisories.
	DefaultCron = "0 0 */2 * * *"
	// DefaultPriority ranks Vendor/CNA advisories highest for Canonical Score precedence.
	DefaultPriority = 10
)

// Config configures the Fortinet PSIRT Collector.
type Config struct {
	FeedURL         string
	MaxItems        int
	SkipDetailFetch bool
}

// DetailAdvisory holds structured fields parsed from a Fortinet PSIRT HTML advisory page.
type DetailAdvisory struct {
	IRNumber         string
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

// Collector ingests Fortinet PSIRT advisories via RSS + polite isolated detail page parsing.
type Collector struct {
	client *collector.RateLimitedHTTPClient
	cfg    Config
	meta   collector.SourceMetadata
}

// New constructs a Fortinet PSIRT Collector.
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
			Name:            "Fortinet PSIRT Advisories",
			Category:        "vendor",
			Region:          "GLOBAL",
			Protocol:        generic.ProtocolRSS,
			DefaultCron:     DefaultCron,
			DefaultPriority: DefaultPriority,
			Description:     "Fortinet FortiGuard PSIRT RSS feed with polite rate-limited FG-IR advisory detail parser",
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
		"Accept": "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Fortinet PSIRT RSS feed %s: %w", feedURL, err)
	}

	items, err := generic.ParseFeed(rawFeed)
	if err != nil {
		return nil, nil, fmt.Errorf("parse Fortinet PSIRT RSS feed %s: %w", feedURL, err)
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
		irID := extractFGIRID(item.GUID, link, item.Title, item.Summary)
		guid := irID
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

		adv := c.buildAdvisory(ctx, item, link, irID, skipDetail)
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

func (c *Collector) buildAdvisory(ctx context.Context, item generic.FeedItem, link, irID string, skipDetail bool) collector.NormalizedAdvisory {
	rssTitle := strings.Join(strings.Fields(generic.HTMLToMarkdown(item.Title)), " ")
	rssSummary := generic.HTMLToMarkdown(item.Summary)
	rssContent := generic.HTMLToMarkdown(item.Content)
	if rssContent == "" {
		rssContent = rssSummary
	}

	extID := irID
	if extID == "" {
		extID = strings.TrimSpace(item.GUID)
	}
	if extID == "" {
		extID = link
	}

	adv := collector.NormalizedAdvisory{
		ExternalID:      extID,
		Region:          "GLOBAL",
		Title:           rssTitle,
		Summary:         generic.TruncateSummary(rssSummary, 500),
		ContentMarkdown: rssContent,
		SourceURL:       link,
		Severity:        string(domain.SeverityUnknown),
		Tags:            generic.MergeTags([]string{"fortinet", "vendor", "psirt"}, item.Categories),
		CVEIDs:          ingest.ExtractCVEIDs(rssTitle, rssSummary, rssContent),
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
			{URL: link, RefType: "advisory", Label: rssTitle},
		}
	}

	rawEnvelope := map[string]any{
		"rss_item": item,
	}

	// Polite, fault-isolated detail page fetch and parsing.
	if !skipDetail && link != "" {
		detailBytes, _, _, err := c.client.GetBytes(ctx, link, map[string]string{
			"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
		})
		if err != nil {
			// Fault-isolated fallback: keep RSS advisory data intact and record detail fallback tag.
			adv.Tags = generic.MergeTags(adv.Tags, []string{"detail-fetch-fallback"})
			rawEnvelope["detail_error"] = err.Error()
		} else {
			detail := ParseAdvisoryDetail(detailBytes, link)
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
	if d.IRNumber != "" {
		adv.ExternalID = d.IRNumber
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

// --- Fortinet PSIRT HTML Detail Parser ---

var (
	reFGIRID       = regexp.MustCompile(`(?i)\b(FG-IR-\d{2,4}-\d{3,5})\b`)
	reCVSSVector   = regexp.MustCompile(`CVSS:3\.[01]/[A-Za-z0-9:/._-]+|CVSS:4\.0/[A-Za-z0-9:/._-]+`)
	reCVSSScore    = regexp.MustCompile(`(?i)CVSS(?:v3(?:\.1)?)?\s*(?:Base\s*)?Score\s*[:\-]?\s*([0-9]+(?:\.[0-9]+)?)`)
	reSeverityLine = regexp.MustCompile(`(?i)(?:Severity|Impact\s+Rating)\s*[:\-]?\s*(Critical|High|Medium|Low|Informational|Info)\b`)
	reTitleTag     = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reH1Tag        = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
	reTable        = regexp.MustCompile(`(?is)<table\b[^>]*>(.*?)</table>`)
	reTR           = regexp.MustCompile(`(?is)<tr\b[^>]*>(.*?)</tr>`)
	reCell         = regexp.MustCompile(`(?is)<t[hd]\b[^>]*>(.*?)</t[hd]>`)
	reHref         = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>(.*?)</a>`)
	reStripTags    = regexp.MustCompile(`(?s)<[^>]+>`)

	reFortiProductLine = regexp.MustCompile(`(?i)\b(FortiOS|FortiGate|FortiProxy|FortiManager|FortiAnalyzer|FortiWeb|FortiSwitch|FortiClient(?:\s+(?:Windows|Linux|macOS|EMS))?|FortiAP(?:-U|-W2)?|FortiMail|FortiVoice|FortiADC|FortiSIEM|FortiSOAR|FortiNAC|FortiPAM|FortiAuthenticator|FortiSandbox|FortiPortal|FortiWLC|FortiDeceptor|FortiTester)\b\s*(?:version\s*)?(.*)`)
	reVersionRange     = regexp.MustCompile(`(?i)(\d+(?:\.\d+)+)\s*(?:through|to|-|–)\s*(\d+(?:\.\d+)+)`)
	reFixedVersion     = regexp.MustCompile(`(?i)(?:upgrade\s+to|update\s+to|fixed\s+in|migrate\s+to)\s+(?:[A-Za-z0-9_-]+\s+)?(?:version\s+)?(\d+(?:\.\d+)+)`)
	reSingleVersion    = regexp.MustCompile(`\b(\d+\.\d+(?:\.\d+)*)\b`)
	reSectionHeading   = regexp.MustCompile(`(?im)^#{1,4}\s*(.+?)\s*$`)
)

// ParseAdvisoryDetail extracts structured metadata, CVSS, CVEs, affected/fixed Forti* product ranges,
// and remediation guidance from a Fortinet PSIRT advisory HTML page.
func ParseAdvisoryDetail(rawHTML []byte, pageURL string) DetailAdvisory {
	htmlStr := string(rawHTML)
	md := generic.HTMLToMarkdown(htmlStr)
	plain := cleanHTMLText(htmlStr)

	detail := DetailAdvisory{
		IRNumber:        extractFGIRID(pageURL, plain),
		ContentMarkdown: md,
		CVEIDs:          ingest.ExtractCVEIDs(plain),
		CWEs:            ingest.NormalizeCWEIDs(plain),
	}

	// Title extraction: prefer <h1>, then <title>.
	if m := reH1Tag.FindStringSubmatch(htmlStr); len(m) == 2 {
		detail.Title = cleanHTMLText(m[1])
	}
	if detail.Title == "" {
		if m := reTitleTag.FindStringSubmatch(htmlStr); len(m) == 2 {
			detail.Title = cleanHTMLText(m[1])
		}
	}

	// CVSS Vector & Score.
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

	// Parse Markdown sections for Summary, Solutions/Workarounds, and Affected Products.
	sections := splitMarkdownSections(md)
	if s := firstNonEmptySection(sections, "summary", "description"); s != "" {
		detail.Summary = generic.TruncateSummary(s, 500)
	}
	if detail.Summary == "" {
		detail.Summary = generic.TruncateSummary(md, 500)
	}

	var remParts []string
	if sol := firstNonEmptySection(sections, "solutions", "solution", "remediation"); sol != "" {
		remParts = append(remParts, sol)
	}
	if wa := firstNonEmptySection(sections, "workarounds", "workaround", "mitigation", "mitigations"); wa != "" {
		remParts = append(remParts, "Workaround:\n"+wa)
	}
	detail.Remediation = strings.Join(remParts, "\n\n")

	// Extract Affected Packages from HTML tables first, then supplement from affected/solutions prose lines.
	pkgs := parseFortinetAffectedTables(htmlStr)
	if len(pkgs) == 0 {
		affectedText := firstNonEmptySection(sections, "affected products", "affected versions", "affected")
		solutionText := firstNonEmptySection(sections, "solutions", "solution")
		pkgs = parseFortinetAffectedLines(affectedText, solutionText)
	}
	detail.AffectedPackages = generic.DedupeAffectedPackages(pkgs)

	// Extract external references from HTML links.
	detail.References = extractFortinetReferences(htmlStr, pageURL)

	return detail
}

func parseFortinetAffectedTables(htmlStr string) []collector.NormalizedAffectedPackage {
	var pkgs []collector.NormalizedAffectedPackage
	tables := reTable.FindAllStringSubmatch(htmlStr, -1)
	for _, tbl := range tables {
		rows := reTR.FindAllStringSubmatch(tbl[1], -1)
		if len(rows) < 2 {
			continue
		}
		headerCells := extractCells(rows[0][1])
		prodCol, affCol, solCol := locateFortinetTableColumns(headerCells)
		if prodCol < 0 && affCol < 0 {
			continue
		}

		for _, row := range rows[1:] {
			cells := extractCells(row[1])
			if len(cells) == 0 {
				continue
			}
			var prodText, affText, solText string
			if prodCol >= 0 && prodCol < len(cells) {
				prodText = cells[prodCol]
			}
			if affCol >= 0 && affCol < len(cells) {
				affText = cells[affCol]
			}
			if solCol >= 0 && solCol < len(cells) {
				solText = cells[solCol]
			}

			// Skip rows stating "Not affected" or "N/A".
			if isNotAffectedText(affText) {
				continue
			}

			productNorm := normalizeFortinetProduct(prodText)
			if productNorm == "" {
				if m := reFortiProductLine.FindStringSubmatch(affText); len(m) >= 2 {
					productNorm = normalizeFortinetProduct(m[1])
				}
			}
			if productNorm == "" {
				continue
			}

			rowPkgs := buildFortinetPackagesFromText(productNorm, affText, solText)
			pkgs = append(pkgs, rowPkgs...)
		}
	}
	return pkgs
}

func locateFortinetTableColumns(headers []string) (prodCol, affCol, solCol int) {
	prodCol, affCol, solCol = -1, -1, -1
	for i, h := range headers {
		low := strings.ToLower(strings.TrimSpace(h))
		switch {
		case strings.Contains(low, "product"):
			prodCol = i
		case strings.Contains(low, "affected") || strings.Contains(low, "version"):
			if affCol < 0 {
				affCol = i
			}
		case strings.Contains(low, "solution") || strings.Contains(low, "fixed") || strings.Contains(low, "upgrade"):
			solCol = i
		}
	}
	return prodCol, affCol, solCol
}

func parseFortinetAffectedLines(affectedText, solutionText string) []collector.NormalizedAffectedPackage {
	if strings.TrimSpace(affectedText) == "" {
		return nil
	}

	// Extract fixed version hints per product from solutionText.
	fixedByProd := make(map[string][]string)
	for _, line := range strings.Split(solutionText, "\n") {
		if m := reFortiProductLine.FindStringSubmatch(line); len(m) >= 3 {
			prod := normalizeFortinetProduct(m[1])
			if fm := reFixedVersion.FindStringSubmatch(line); len(fm) == 2 {
				fixedByProd[prod] = append(fixedByProd[prod], fm[1])
			} else if sm := reSingleVersion.FindStringSubmatch(m[2]); len(sm) == 2 {
				fixedByProd[prod] = append(fixedByProd[prod], sm[1])
			}
		}
	}

	var pkgs []collector.NormalizedAffectedPackage
	for _, line := range strings.Split(affectedText, "\n") {
		trimmed := strings.TrimSpace(strings.TrimLeft(line, "-*• "))
		if trimmed == "" || isNotAffectedText(trimmed) {
			continue
		}
		m := reFortiProductLine.FindStringSubmatch(trimmed)
		if len(m) < 3 {
			continue
		}
		prod := normalizeFortinetProduct(m[1])
		rest := m[2]
		linePkgs := buildFortinetPackagesFromText(prod, rest, "")
		for i := range linePkgs {
			if linePkgs[i].FixedVersion == "" {
				linePkgs[i].FixedVersion = matchBranchFixedVersion(linePkgs[i].VersionStart, fixedByProd[prod])
			}
		}
		pkgs = append(pkgs, linePkgs...)
	}
	return pkgs
}

func buildFortinetPackagesFromText(productNorm, affText, solText string) []collector.NormalizedAffectedPackage {
	fixedVer := ""
	if m := reFixedVersion.FindStringSubmatch(solText); len(m) == 2 {
		fixedVer = m[1]
	} else if solText != "" {
		if m := reSingleVersion.FindStringSubmatch(solText); len(m) == 2 {
			fixedVer = m[1]
		}
	}

	// Multiple ranges may appear separated by ";" or "," or newlines.
	ranges := reVersionRange.FindAllStringSubmatch(affText, -1)
	if len(ranges) > 0 {
		out := make([]collector.NormalizedAffectedPackage, 0, len(ranges))
		for _, r := range ranges {
			out = append(out, collector.NormalizedAffectedPackage{
				VendorNorm:            "fortinet",
				ProductNorm:           productNorm,
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          r[1],
				VersionStartInclusive: true,
				VersionEnd:            r[2],
				VersionEndInclusive:   true,
				FixedVersion:          fixedVer,
			})
		}
		return out
	}

	// Single version or branch (e.g., "FortiOS 7.4 all versions" or "7.4.3").
	if m := reSingleVersion.FindStringSubmatch(affText); len(m) == 2 {
		ver := m[1]
		if strings.Contains(strings.ToLower(affText), "all") {
			return []collector.NormalizedAffectedPackage{{
				VendorNorm:            "fortinet",
				ProductNorm:           productNorm,
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          ver,
				VersionStartInclusive: true,
				FixedVersion:          fixedVer,
			}}
		}
		return []collector.NormalizedAffectedPackage{{
			VendorNorm:            "fortinet",
			ProductNorm:           productNorm,
			VersionScheme:         domain.VersionSchemeVendor,
			VersionStart:          ver,
			VersionStartInclusive: true,
			VersionEnd:            ver,
			VersionEndInclusive:   true,
			FixedVersion:          fixedVer,
		}}
	}

	return []collector.NormalizedAffectedPackage{{
		VendorNorm:    "fortinet",
		ProductNorm:   productNorm,
		VersionScheme: domain.VersionSchemeVendor,
		FixedVersion:  fixedVer,
	}}
}

func matchBranchFixedVersion(startVer string, candidates []string) string {
	if len(candidates) == 0 {
		return ""
	}
	parts := strings.Split(startVer, ".")
	if len(parts) >= 2 {
		prefix := parts[0] + "." + parts[1] + "."
		for _, c := range candidates {
			if strings.HasPrefix(c, prefix) {
				return c
			}
		}
	}
	return candidates[0]
}

func normalizeFortinetProduct(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip trailing version tokens like "7.4" or "7.2.x" from product column.
	if m := reFortiProductLine.FindStringSubmatch(s); len(m) >= 2 {
		return generic.NormalizeIdentifier(m[1])
	}
	return generic.NormalizeIdentifier(s)
}

func isNotAffectedText(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	return low == "" ||
		strings.Contains(low, "not affected") ||
		strings.Contains(low, "unaffected") ||
		low == "n/a" ||
		low == "none"
}

func extractFGIRID(texts ...string) string {
	for _, txt := range texts {
		if m := reFGIRID.FindStringSubmatch(txt); len(m) == 2 {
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
		if m := reSectionHeading.FindStringSubmatch(line); len(m) == 2 {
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

func extractFortinetReferences(htmlStr, pageURL string) []collector.NormalizedReference {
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
		if strings.Contains(strings.ToLower(resolved), "fortiguard.com") || strings.Contains(strings.ToLower(resolved), "fortinet.com") {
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
