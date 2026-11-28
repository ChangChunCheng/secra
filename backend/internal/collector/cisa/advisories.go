package cisa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// AdvisoriesSlug is the canonical Source slug for CISA Cybersecurity & ICS Advisories.
	AdvisoriesSlug = "cisa-advisories"
	// DefaultAdvisoriesFeedURL is the zero-key public CISA Cybersecurity Advisories RSS feed.
	DefaultAdvisoriesFeedURL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
	// AdvisoriesCursorLastPublished stores the incremental publication watermark in sources.cursor_state.
	AdvisoriesCursorLastPublished = "last_published_at"
)

var (
	// Official CISA advisory identifier patterns:
	//   - AA25-123A (Cybersecurity Advisories)
	//   - TA23-123A (Legacy Technical Alerts)
	//   - ICSA-25-045-01 / ICSMA-25-045-01 (ICS / ICS Medical Advisories)
	//   - AR25-123A (Analysis Reports)
	//   - MAR-10412345-1.v1 (Malware Analysis Reports)
	//   - CISA-2025-001 (Alert / Pre-CVE IDs)
	cisaAdvisoryIDRegex = regexp.MustCompile(`(?i)\b(?:ICSMA-\d{2}-\d{3}-\d{2}[A-Z]?|ICSA-\d{2}-\d{3}-\d{2}[A-Z]?|AA\d{2}-\d{3}[A-Z]?|TA\d{2}-\d{3}[A-Z]?|AR\d{2}-\d{3}[A-Z]?|MAR-\d{5,}(?:-\d+(?:\.v\d+)?)?|CISA-\d{4}-\d+)\b`)
)

// Compile-time check that AdvisoriesCollector implements collector.Collector.
var _ collector.Collector = (*AdvisoriesCollector)(nil)

// AdvisoriesConfig configures the CISA Advisories Collector.
type AdvisoriesConfig struct {
	FeedURL     string
	DisableCSAF bool // By default, linked CSAF 2.0 JSON documents are fetched and merged when present.
}

// AdvisoriesCollector fetches CISA Cybersecurity Advisories and ICS Advisories from the official
// RSS/Atom feed and optionally enriches items that link to a CSAF 2.0 JSON document.
type AdvisoriesCollector struct {
	httpClient *collector.RateLimitedHTTPClient
	feedURL    string
	enableCSAF bool
}

// NewAdvisories constructs a zero-key CISA Advisories Collector.
func NewAdvisories(httpClient *collector.RateLimitedHTTPClient, cfg AdvisoriesConfig) *AdvisoriesCollector {
	if httpClient == nil {
		httpClient = collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{})
	}
	feedURL := strings.TrimSpace(cfg.FeedURL)
	if feedURL == "" {
		feedURL = DefaultAdvisoriesFeedURL
	}
	return &AdvisoriesCollector{
		httpClient: httpClient,
		feedURL:    feedURL,
		enableCSAF: !cfg.DisableCSAF,
	}
}

// Slug returns the canonical Source slug ("cisa-advisories").
func (c *AdvisoriesCollector) Slug() string {
	return AdvisoriesSlug
}

// Metadata returns static capabilities and defaults matching SECRA's Source catalog.
func (c *AdvisoriesCollector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            AdvisoriesSlug,
		Name:            "CISA Cybersecurity Advisories",
		Category:        "cert",
		Region:          "US",
		Protocol:        "csaf_2_0",
		DefaultCron:     "0 */30 * * * *",
		DefaultPriority: 30,
		Description:     "CISA Cybersecurity Advisories, Alerts, and ICS Advisories (RSS/Atom feed with optional CSAF 2.0 enrichment and Pre-CVE support).",
	}
}

// Fetch retrieves CISA Advisories from the configured RSS/Atom feed, enriches items with linked
// CSAF 2.0 JSON documents when available, and advances the last_published_at cursor.
func (c *AdvisoriesCollector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := getConfigString(req.Config, "feed_url", "feedURL", "base_url", "url")
	if feedURL == "" {
		feedURL = c.feedURL
	}
	enableCSAF := getConfigBool(req.Config, c.enableCSAF, "enable_csaf", "enableCSAF")

	body, _, _, err := c.httpClient.GetBytes(ctx, feedURL, map[string]string{
		"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("fetch CISA advisories feed from %s: %w", feedURL, err)
	}

	items, err := parseFeedItems(body, feedURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CISA advisories feed from %s: %w", feedURL, err)
	}

	prevCursorTime, hasPrevCursor := parseAdvisoriesCursor(req.Cursor)
	nextCursor := cloneCursor(req.Cursor)

	var maxPublished time.Time
	advisories := make([]collector.NormalizedAdvisory, 0, len(items))

	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		itemTime := item.EffectiveTime()
		if !shouldIncludeFeedItem(itemTime, req, prevCursorTime, hasPrevCursor) {
			continue
		}

		var csafDoc *csafDocument
		var csafRaw json.RawMessage
		if enableCSAF && item.CSAFURL != "" {
			if doc, raw, fetchErr := c.fetchCSAFDocument(ctx, item.CSAFURL); fetchErr == nil && doc != nil {
				csafDoc = doc
				csafRaw = raw
			}
		}

		adv, ok := normalizeCISAAdvisory(item, csafDoc, csafRaw)
		if !ok {
			continue
		}

		effectiveAdvTime := adv.PublishedAt
		if adv.UpdatedAt.After(effectiveAdvTime) {
			effectiveAdvTime = adv.UpdatedAt
		}
		if !effectiveAdvTime.IsZero() && effectiveAdvTime.After(maxPublished) {
			maxPublished = effectiveAdvTime
		}

		advisories = append(advisories, adv)
	}

	candidateCursor := maxPublished
	if hasPrevCursor && prevCursorTime.After(candidateCursor) {
		candidateCursor = prevCursorTime
	}
	if !candidateCursor.IsZero() {
		nextCursor[AdvisoriesCursorLastPublished] = candidateCursor.UTC().Format(time.RFC3339)
	}

	return advisories, nextCursor, nil
}

func (c *AdvisoriesCollector) fetchCSAFDocument(ctx context.Context, csafURL string) (*csafDocument, json.RawMessage, error) {
	body, _, _, err := c.httpClient.GetBytes(ctx, csafURL, map[string]string{
		"Accept": "application/csaf+json, application/json",
	})
	if err != nil {
		return nil, nil, err
	}
	var doc csafDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, nil, err
	}
	return &doc, json.RawMessage(bytes.Clone(body)), nil
}

func shouldIncludeFeedItem(itemTime time.Time, req collector.FetchRequest, prevCursor time.Time, hasPrevCursor bool) bool {
	if itemTime.IsZero() {
		return true
	}
	if !req.Until.IsZero() && itemTime.After(req.Until.UTC()) {
		return false
	}
	if req.IsBackfill {
		if !req.Since.IsZero() && itemTime.Before(req.Since.UTC()) {
			return false
		}
		return true
	}
	if hasPrevCursor {
		return itemTime.After(prevCursor.UTC())
	}
	if !req.Since.IsZero() && itemTime.Before(req.Since.UTC()) {
		return false
	}
	return true
}

func parseAdvisoriesCursor(cursor map[string]any) (time.Time, bool) {
	if cursor == nil {
		return time.Time{}, false
	}
	for _, key := range []string{AdvisoriesCursorLastPublished, "lastPublishedAt"} {
		if raw, ok := cursor[key]; ok {
			if s, ok := raw.(string); ok {
				if t := parseFlexibleTimestamp(s); !t.IsZero() {
					return t, true
				}
			}
		}
	}
	return time.Time{}, false
}

// Feed parsing structures (RSS 2.0 and Atom 1.0).

type feedItem struct {
	GUID        string    `json:"guid,omitempty"`
	Title       string    `json:"title,omitempty"`
	Link        string    `json:"link,omitempty"`
	SummaryHTML string    `json:"summary_html,omitempty"`
	ContentHTML string    `json:"content_html,omitempty"`
	Categories  []string  `json:"categories,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	CSAFURL     string    `json:"csaf_url,omitempty"`
	Links       []string  `json:"links,omitempty"`
}

func (f feedItem) EffectiveTime() time.Time {
	if f.UpdatedAt.After(f.PublishedAt) {
		return f.UpdatedAt
	}
	return f.PublishedAt
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title string    `xml:"title"`
	Link  string    `xml:"link"`
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title          string         `xml:"title"`
	Link           string         `xml:"link"`
	GUID           string         `xml:"guid"`
	Description    string         `xml:"description"`
	ContentEncoded string         `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	PubDate        string         `xml:"pubDate"`
	DCDate         string         `xml:"http://purl.org/dc/elements/1.1/ date"`
	Categories     []string       `xml:"category"`
	Enclosures     []rssEnclosure `xml:"enclosure"`
}

type rssEnclosure struct {
	URL  string `xml:"url,attr"`
	Type string `xml:"type,attr"`
}

type atomFeed struct {
	XMLName xml.Name    `xml:"feed"`
	Title   string      `xml:"title"`
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID         string         `xml:"id"`
	Title      string         `xml:"title"`
	Links      []atomLink     `xml:"link"`
	Summary    string         `xml:"summary"`
	Content    string         `xml:"content"`
	Published  string         `xml:"published"`
	Updated    string         `xml:"updated"`
	Categories []atomCategory `xml:"category"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type atomCategory struct {
	Term  string `xml:"term,attr"`
	Label string `xml:"label,attr"`
}

func parseFeedItems(data []byte, feedURL string) ([]feedItem, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty XML feed body")
	}

	rootName, err := detectXMLRootElement(trimmed)
	if err != nil {
		return nil, err
	}

	baseURL, _ := url.Parse(feedURL)

	switch strings.ToLower(rootName) {
	case "rss":
		var doc rssDocument
		if err := xml.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode RSS 2.0 XML: %w", err)
		}
		out := make([]feedItem, 0, len(doc.Channel.Items))
		for _, it := range doc.Channel.Items {
			pub := parseFlexibleTimestamp(firstNonEmpty(it.PubDate, it.DCDate))
			link := resolveHTTPURL(it.Link, baseURL)
			if link == "" {
				link = strings.TrimSpace(it.Link)
			}
			itemBase := baseURL
			if parsedLink, err := url.Parse(link); err == nil && parsedLink.IsAbs() {
				itemBase = parsedLink
			}

			bodyHTML := firstNonEmpty(it.ContentEncoded, it.Description)
			extractedLinks := extractHTMLLinks(bodyHTML, itemBaseString(itemBase))

			csafURL := ""
			for _, enc := range it.Enclosures {
				resolved := resolveHTTPURL(enc.URL, itemBase)
				if resolved != "" && isCSAFLink(resolved, enc.Type) {
					csafURL = resolved
					break
				}
			}
			if csafURL == "" {
				csafURL = findCSAFLink(extractedLinks)
			}

			out = append(out, feedItem{
				GUID:        strings.TrimSpace(it.GUID),
				Title:       strings.TrimSpace(stripTags(it.Title)),
				Link:        link,
				SummaryHTML: strings.TrimSpace(it.Description),
				ContentHTML: strings.TrimSpace(bodyHTML),
				Categories:  ingest.NormalizeTags(it.Categories),
				PublishedAt: pub,
				UpdatedAt:   pub,
				CSAFURL:     csafURL,
				Links:       extractedLinks,
			})
		}
		return out, nil

	case "feed":
		var doc atomFeed
		if err := xml.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode Atom XML: %w", err)
		}
		out := make([]feedItem, 0, len(doc.Entries))
		for _, entry := range doc.Entries {
			pub := parseFlexibleTimestamp(entry.Published)
			upd := parseFlexibleTimestamp(entry.Updated)
			if pub.IsZero() {
				pub = upd
			}
			if upd.IsZero() {
				upd = pub
			}

			var primaryLink, csafURL string
			var extraLinks []string
			for _, l := range entry.Links {
				resolved := resolveHTTPURL(l.Href, baseURL)
				if resolved == "" {
					continue
				}
				if csafURL == "" && isCSAFLink(resolved, l.Type) {
					csafURL = resolved
				}
				if primaryLink == "" && (l.Rel == "" || l.Rel == "alternate") && !isCSAFLink(resolved, l.Type) {
					primaryLink = resolved
				} else {
					extraLinks = append(extraLinks, resolved)
				}
			}

			itemBase := baseURL
			if parsedLink, err := url.Parse(primaryLink); err == nil && parsedLink.IsAbs() {
				itemBase = parsedLink
			}

			bodyHTML := firstNonEmpty(entry.Content, entry.Summary)
			htmlLinks := extractHTMLLinks(bodyHTML, itemBaseString(itemBase))
			allLinks := append(extraLinks, htmlLinks...)
			if csafURL == "" {
				csafURL = findCSAFLink(allLinks)
			}

			cats := make([]string, 0, len(entry.Categories))
			for _, cat := range entry.Categories {
				if label := firstNonEmpty(cat.Label, cat.Term); label != "" {
					cats = append(cats, label)
				}
			}

			out = append(out, feedItem{
				GUID:        strings.TrimSpace(entry.ID),
				Title:       strings.TrimSpace(stripTags(entry.Title)),
				Link:        primaryLink,
				SummaryHTML: strings.TrimSpace(entry.Summary),
				ContentHTML: strings.TrimSpace(bodyHTML),
				Categories:  ingest.NormalizeTags(cats),
				PublishedAt: pub,
				UpdatedAt:   upd,
				CSAFURL:     csafURL,
				Links:       allLinks,
			})
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unsupported XML feed root element <%s>", rootName)
	}
}

func detectXMLRootElement(data []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("inspect XML root element: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok {
			return start.Name.Local, nil
		}
	}
}

func itemBaseString(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.String()
}

func isCSAFLink(rawURL, mediaType string) bool {
	lowerType := strings.ToLower(strings.TrimSpace(mediaType))
	if strings.Contains(lowerType, "csaf") || lowerType == "application/json" {
		return true
	}
	lowerURL := strings.ToLower(rawURL)
	if !strings.HasSuffix(lowerURL, ".json") && !strings.Contains(lowerURL, ".json?") {
		return false
	}
	return strings.Contains(lowerURL, "csaf") || cisaAdvisoryIDRegex.MatchString(rawURL)
}

func findCSAFLink(links []string) string {
	for _, u := range links {
		if isCSAFLink(u, "") {
			return u
		}
	}
	return ""
}

// CSAF 2.0 subset wire types for enriching CISA advisories when a CSAF JSON link is present.

type csafDocument struct {
	Document        csafDocumentMeta    `json:"document"`
	ProductTree     csafProductTree     `json:"product_tree"`
	Vulnerabilities []csafVulnerability `json:"vulnerabilities"`
}

type csafDocumentMeta struct {
	Title      string          `json:"title"`
	Category   string          `json:"category"`
	Tracking   csafTracking    `json:"tracking"`
	Notes      []csafNote      `json:"notes"`
	References []csafReference `json:"references"`
}

type csafTracking struct {
	ID                 string `json:"id"`
	InitialReleaseDate string `json:"initial_release_date"`
	CurrentReleaseDate string `json:"current_release_date"`
}

type csafNote struct {
	Category string `json:"category"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

type csafReference struct {
	Category string `json:"category"`
	Summary  string `json:"summary"`
	URL      string `json:"url"`
}

type csafProductTree struct {
	Branches         []csafBranch      `json:"branches"`
	FullProductNames []csafFullProduct `json:"full_product_names"`
}

type csafBranch struct {
	Category string           `json:"category"`
	Name     string           `json:"name"`
	Product  *csafFullProduct `json:"product"`
	Branches []csafBranch     `json:"branches"`
}

type csafFullProduct struct {
	Name                        string                  `json:"name"`
	ProductID                   string                  `json:"product_id"`
	ProductIdentificationHelper *csafProductIdentHelper `json:"product_identification_helper"`
}

type csafProductIdentHelper struct {
	CPE  string `json:"cpe"`
	PURL string `json:"purl"`
}

type csafVulnerability struct {
	CVE           string            `json:"cve"`
	Title         string            `json:"title"`
	CWE           *csafCWE          `json:"cwe"`
	Notes         []csafNote        `json:"notes"`
	Scores        []csafScore       `json:"scores"`
	ProductStatus csafProductStatus `json:"product_status"`
	Remediations  []csafRemediation `json:"remediations"`
	References    []csafReference   `json:"references"`
}

type csafCWE struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type csafScore struct {
	Products []string    `json:"products"`
	CVSSV3   *csafCVSSV3 `json:"cvss_v3"`
	CVSSV2   *csafCVSSV2 `json:"cvss_v2"`
}

type csafCVSSV3 struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type csafCVSSV2 struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
}

type csafProductStatus struct {
	KnownAffected []string `json:"known_affected"`
	Fixed         []string `json:"fixed"`
}

type csafRemediation struct {
	Category string `json:"category"`
	Details  string `json:"details"`
	URL      string `json:"url"`
}

type csafProductInfo struct {
	Vendor  string
	Product string
	Version string
	CPE     string
	PURL    string
}

func normalizeCISAAdvisory(item feedItem, csafDoc *csafDocument, csafRaw json.RawMessage) (collector.NormalizedAdvisory, bool) {
	title := strings.TrimSpace(item.Title)
	if title == "" && csafDoc != nil {
		title = strings.TrimSpace(csafDoc.Document.Title)
	}
	if title == "" {
		return collector.NormalizedAdvisory{}, false
	}

	externalID := extractCISAAdvisoryID(csafDoc, item)
	if externalID == "" {
		return collector.NormalizedAdvisory{}, false
	}

	summaryMD := htmlToMarkdown(item.SummaryHTML)
	contentMD := htmlToMarkdown(item.ContentHTML)
	if contentMD == "" {
		contentMD = summaryMD
	}

	summary := strings.TrimSpace(stripTags(item.SummaryHTML))
	if summary == "" {
		summary = firstParagraph(contentMD)
	}

	publishedAt := item.PublishedAt
	updatedAt := item.UpdatedAt
	severity := domain.SeverityUnknown
	var cvssScore *float64
	var cvssVector string
	var remediationParts []string
	var explicitCVEs []string
	var cweRaw []string
	var affectedPkgs []collector.NormalizedAffectedPackage

	refsSeen := make(map[string]struct{})
	var refs []collector.NormalizedReference
	addRef := func(u, refType, label string, tags []string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if _, dup := refsSeen[u]; dup {
			return
		}
		refsSeen[u] = struct{}{}
		refs = append(refs, collector.NormalizedReference{
			URL:     u,
			RefType: refType,
			Label:   strings.TrimSpace(label),
			Tags:    ingest.NormalizeTags(tags),
		})
	}

	if item.Link != "" {
		addRef(item.Link, "advisory", "CISA Advisory", []string{"cisa"})
	}
	if item.CSAFURL != "" {
		addRef(item.CSAFURL, "csaf", "CSAF 2.0 Document", []string{"cisa", "csaf"})
	}
	for _, u := range item.Links {
		addRef(u, "reference", "", []string{"cisa"})
	}

	// Merge optional CSAF 2.0 enrichment when available.
	if csafDoc != nil {
		if t := parseFlexibleTimestamp(csafDoc.Document.Tracking.InitialReleaseDate); !t.IsZero() && publishedAt.IsZero() {
			publishedAt = t
		}
		if t := parseFlexibleTimestamp(csafDoc.Document.Tracking.CurrentReleaseDate); !t.IsZero() && t.After(updatedAt) {
			updatedAt = t
		}

		var csafNoteSections []string
		for _, n := range csafDoc.Document.Notes {
			txt := strings.TrimSpace(n.Text)
			if txt == "" {
				continue
			}
			if summary == "" && strings.EqualFold(n.Category, "summary") {
				summary = txt
			}
			catHeading := strings.TrimSpace(n.Category)
			if catHeading != "" {
				catHeading = strings.ToUpper(catHeading[:1]) + catHeading[1:]
			}
			heading := firstNonEmpty(n.Title, catHeading)
			if heading != "" {
				csafNoteSections = append(csafNoteSections, fmt.Sprintf("### %s\n\n%s", heading, txt))
			} else {
				csafNoteSections = append(csafNoteSections, txt)
			}
		}

		for _, r := range csafDoc.Document.References {
			addRef(r.URL, inferCSAFRefType(r.Category), r.Summary, []string{"cisa", "csaf"})
		}

		productIndex := indexCSAFProducts(csafDoc.ProductTree)
		pkgSeen := make(map[string]struct{})
		remSeen := make(map[string]struct{})

		for _, v := range csafDoc.Vulnerabilities {
			if cve := strings.ToUpper(strings.TrimSpace(v.CVE)); cve != "" {
				explicitCVEs = append(explicitCVEs, cve)
			}
			if v.CWE != nil && strings.TrimSpace(v.CWE.ID) != "" {
				cweRaw = append(cweRaw, v.CWE.ID)
			}

			// Select the highest CVSS score across listed vulnerabilities in the CSAF document.
			for _, sc := range v.Scores {
				if sc.CVSSV3 != nil {
					if cvssScore == nil || sc.CVSSV3.BaseScore > *cvssScore {
						s := sc.CVSSV3.BaseScore
						cvssScore = &s
						cvssVector = strings.TrimSpace(sc.CVSSV3.VectorString)
						severity = parseCSAFSeverity(sc.CVSSV3.BaseSeverity, s)
					}
				} else if sc.CVSSV2 != nil && cvssScore == nil {
					s := sc.CVSSV2.BaseScore
					cvssScore = &s
					cvssVector = strings.TrimSpace(sc.CVSSV2.VectorString)
					severity = ingest.SeverityFromCVSS(s)
				}
			}

			for _, rem := range v.Remediations {
				line := strings.TrimSpace(rem.Details)
				if rem.URL != "" {
					addRef(rem.URL, "mitigation", rem.Category, []string{"cisa", "csaf"})
					if line != "" {
						line = fmt.Sprintf("%s (%s)", line, strings.TrimSpace(rem.URL))
					} else {
						line = strings.TrimSpace(rem.URL)
					}
				}
				if line != "" {
					if _, dup := remSeen[line]; !dup {
						remSeen[line] = struct{}{}
						remediationParts = append(remediationParts, line)
					}
				}
			}

			for _, r := range v.References {
				addRef(r.URL, inferCSAFRefType(r.Category), r.Summary, []string{"cisa", "csaf"})
			}

			for _, pid := range v.ProductStatus.KnownAffected {
				info, ok := productIndex[pid]
				if !ok {
					continue
				}
				pkg, ok := buildCSAFAffectedPackage(info)
				if !ok {
					continue
				}
				key := fmt.Sprintf("%s|%s|%s|%s|%s", pkg.VendorNorm, pkg.ProductNorm, pkg.CPE, pkg.PURL, pkg.VersionStart)
				if _, dup := pkgSeen[key]; dup {
					continue
				}
				pkgSeen[key] = struct{}{}
				affectedPkgs = append(affectedPkgs, pkg)
			}
		}

		if len(csafNoteSections) > 0 {
			var combined strings.Builder
			if contentMD != "" {
				combined.WriteString(contentMD)
				combined.WriteString("\n\n")
			}
			combined.WriteString("## CSAF Details\n\n")
			combined.WriteString(strings.Join(csafNoteSections, "\n\n"))
			contentMD = strings.TrimSpace(combined.String())
		}
	}

	sort.Slice(affectedPkgs, func(i, j int) bool {
		if affectedPkgs[i].VendorNorm != affectedPkgs[j].VendorNorm {
			return affectedPkgs[i].VendorNorm < affectedPkgs[j].VendorNorm
		}
		if affectedPkgs[i].ProductNorm != affectedPkgs[j].ProductNorm {
			return affectedPkgs[i].ProductNorm < affectedPkgs[j].ProductNorm
		}
		return affectedPkgs[i].CPE < affectedPkgs[j].CPE
	})

	cveIDs := ingest.NormalizeCVEIDs(explicitCVEs, true, title, summary, contentMD)
	cwes := ingest.NormalizeCWEIDs(cweRaw...)
	if len(cwes) == 0 {
		cwes = ingest.NormalizeCWEIDs(summary, contentMD)
	}

	tags := buildCISAAdvisoryTags(externalID, item.Categories, csafDoc != nil, len(cveIDs) == 0)
	remediation := strings.Join(remediationParts, "\n")

	if contentMD == "" {
		contentMD = fmt.Sprintf("# %s\n\n%s", title, summary)
	}

	rawPayload := buildCISARawPayload(item, csafRaw)

	return collector.NormalizedAdvisory{
		ExternalID:       externalID,
		Region:           "US",
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  strings.TrimSpace(contentMD),
		SourceURL:        item.Link,
		Severity:         string(severity),
		CVSSScore:        cvssScore,
		CVSSVector:       cvssVector,
		Remediation:      remediation,
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		ExtractCVEs:      true,
		AffectedPackages: affectedPkgs,
		References:       refs,
		PublishedAt:      publishedAt,
		UpdatedAt:        updatedAt,
		RawPayload:       rawPayload,
	}, true
}

func extractCISAAdvisoryID(csafDoc *csafDocument, item feedItem) string {
	if csafDoc != nil {
		if id := strings.ToUpper(strings.TrimSpace(csafDoc.Document.Tracking.ID)); id != "" {
			return id
		}
	}
	for _, candidate := range []string{item.Title, item.Link, item.GUID} {
		if m := cisaAdvisoryIDRegex.FindString(candidate); m != "" {
			return strings.ToUpper(m)
		}
	}
	// Deterministic fallback for Pre-CVE notices or bulletins without an AA/ICSA code.
	if item.Link != "" {
		if u, err := url.Parse(item.Link); err == nil {
			base := strings.Trim(path.Base(strings.TrimRight(u.Path, "/")), "/")
			if base != "" && base != "." && base != "/" {
				norm := strings.ToUpper(normalizeIdentifier(base))
				if norm != "" {
					if len(norm) > 64 {
						norm = norm[:64]
					}
					return "CISA-" + norm
				}
			}
		}
	}
	seed := firstNonEmpty(item.GUID, item.Link, item.Title)
	if seed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(seed))
	return "CISA-" + strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func buildCISAAdvisoryTags(externalID string, categories []string, hasCSAF, isPreCVE bool) []string {
	tags := []string{"cisa"}
	upperID := strings.ToUpper(externalID)
	switch {
	case strings.HasPrefix(upperID, "ICSA-"), strings.HasPrefix(upperID, "ICSMA-"):
		tags = append(tags, "ics-advisory")
	case strings.HasPrefix(upperID, "AA"):
		tags = append(tags, "cybersecurity-advisory")
	case strings.HasPrefix(upperID, "MAR-"):
		tags = append(tags, "malware-analysis")
	}
	if hasCSAF {
		tags = append(tags, "csaf-2.0")
	}
	if isPreCVE {
		tags = append(tags, "pre-cve")
	}
	for _, c := range categories {
		if norm := normalizeIdentifier(c); norm != "" {
			tags = append(tags, norm)
		}
	}
	return ingest.NormalizeTags(tags)
}

func buildCISARawPayload(item feedItem, csafRaw json.RawMessage) json.RawMessage {
	envelope := map[string]any{
		"feed_item": item,
	}
	if len(csafRaw) > 0 {
		envelope["csaf"] = csafRaw
	}
	b, err := json.Marshal(envelope)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

func indexCSAFProducts(tree csafProductTree) map[string]csafProductInfo {
	index := make(map[string]csafProductInfo)
	for _, fp := range tree.FullProductNames {
		if fp.ProductID == "" {
			continue
		}
		info := csafProductInfo{Product: fp.Name}
		if fp.ProductIdentificationHelper != nil {
			info.CPE = strings.TrimSpace(fp.ProductIdentificationHelper.CPE)
			info.PURL = strings.TrimSpace(fp.ProductIdentificationHelper.PURL)
		}
		index[fp.ProductID] = info
	}

	var walk func(branches []csafBranch, vendor, product, version string)
	walk = func(branches []csafBranch, vendor, product, version string) {
		for _, br := range branches {
			v, p, ver := vendor, product, version
			switch strings.ToLower(strings.TrimSpace(br.Category)) {
			case "vendor":
				v = strings.TrimSpace(br.Name)
			case "product_name", "product_family":
				if p == "" || strings.EqualFold(br.Category, "product_name") {
					p = strings.TrimSpace(br.Name)
				}
			case "product_version", "product_version_range":
				ver = strings.TrimSpace(br.Name)
			}

			if br.Product != nil && br.Product.ProductID != "" {
				info := csafProductInfo{
					Vendor:  v,
					Product: firstNonEmpty(p, br.Product.Name),
					Version: ver,
				}
				if br.Product.ProductIdentificationHelper != nil {
					info.CPE = strings.TrimSpace(br.Product.ProductIdentificationHelper.CPE)
					info.PURL = strings.TrimSpace(br.Product.ProductIdentificationHelper.PURL)
				}
				index[br.Product.ProductID] = info
			}
			if len(br.Branches) > 0 {
				walk(br.Branches, v, p, ver)
			}
		}
	}
	walk(tree.Branches, "", "", "")
	return index
}

func buildCSAFAffectedPackage(info csafProductInfo) (collector.NormalizedAffectedPackage, bool) {
	vendorNorm := normalizeIdentifier(info.Vendor)
	productNorm := normalizeIdentifier(info.Product)

	// Extract vendor/product from CPE 2.3 if branch hierarchy omitted them.
	if info.CPE != "" && (vendorNorm == "" || productNorm == "") {
		parts := strings.Split(info.CPE, ":")
		if len(parts) >= 5 && strings.HasPrefix(strings.ToLower(info.CPE), "cpe:2.3:") {
			if vendorNorm == "" && parts[3] != "*" && parts[3] != "-" {
				vendorNorm = normalizeIdentifier(parts[3])
			}
			if productNorm == "" && parts[4] != "*" && parts[4] != "-" {
				productNorm = normalizeIdentifier(parts[4])
			}
		}
	}

	if vendorNorm == "" && productNorm == "" && info.CPE == "" && info.PURL == "" {
		return collector.NormalizedAffectedPackage{}, false
	}

	pkg := collector.NormalizedAffectedPackage{
		VendorNorm:    vendorNorm,
		ProductNorm:   productNorm,
		CPE:           info.CPE,
		PURL:          info.PURL,
		VersionScheme: domain.VersionSchemeUnknown,
	}

	ver := strings.TrimSpace(info.Version)
	if ver != "" && ver != "*" && !strings.EqualFold(ver, "all") {
		parseCSAFVersionRange(ver, &pkg)
	}

	return pkg, true
}

func parseCSAFVersionRange(raw string, pkg *collector.NormalizedAffectedPackage) {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	// Strip optional CSAF vers: prefix or common prose operators (<, <=, >=, >)
	switch {
	case strings.HasPrefix(lower, "<="):
		pkg.VersionEnd = strings.TrimSpace(s[2:])
		pkg.VersionEndInclusive = true
		pkg.VersionScheme = domain.VersionSchemeVendor
	case strings.HasPrefix(lower, "<"):
		pkg.VersionEnd = strings.TrimSpace(s[1:])
		pkg.VersionEndInclusive = false
		pkg.VersionScheme = domain.VersionSchemeVendor
	case strings.HasPrefix(lower, ">="):
		pkg.VersionStart = strings.TrimSpace(s[2:])
		pkg.VersionStartInclusive = true
		pkg.VersionScheme = domain.VersionSchemeVendor
	case strings.HasPrefix(lower, ">"):
		pkg.VersionStart = strings.TrimSpace(s[1:])
		pkg.VersionStartInclusive = false
		pkg.VersionScheme = domain.VersionSchemeVendor
	default:
		pkg.VersionStart = s
		pkg.VersionStartInclusive = true
		pkg.VersionEnd = s
		pkg.VersionEndInclusive = true
		pkg.VersionScheme = domain.VersionSchemeExact
	}
}

func parseCSAFSeverity(raw string, score float64) domain.Severity {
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

func inferCSAFRefType(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "self":
		return "advisory"
	case "external":
		return "reference"
	default:
		return "reference"
	}
}

func firstParagraph(md string) string {
	for _, block := range strings.Split(md, "\n\n") {
		t := strings.TrimSpace(block)
		if t != "" && !strings.HasPrefix(t, "#") {
			return t
		}
	}
	return strings.TrimSpace(md)
}
