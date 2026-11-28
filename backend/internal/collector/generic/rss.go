package generic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// ProtocolRSS is the canonical protocol identifier for RSS 2.0 feeds in Registry and sources.protocol.
	ProtocolRSS = "rss"
	// ProtocolAtom is the canonical protocol identifier for Atom 1.0 feeds in Registry and sources.protocol.
	ProtocolAtom = "atom"
	// DefaultRSSSlug is the default slug for a standalone generic RSS/Atom collector.
	DefaultRSSSlug = "rss-generic"
	// DefaultRSSCron is the default polling schedule for generic RSS/Atom feeds.
	DefaultRSSCron = "0 0 * * * *"
)

// FeedItem is the normalized representation of a single RSS 2.0, Atom 1.0, or RDF feed entry.
type FeedItem struct {
	GUID        string    `json:"guid"`
	Title       string    `json:"title"`
	Link        string    `json:"link"`
	Summary     string    `json:"summary"`
	Content     string    `json:"content"`
	PublishedAt time.Time `json:"published_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Categories  []string  `json:"categories,omitempty"`
	Author      string    `json:"author,omitempty"`
}

// RSSConfig configures a generic RSS 2.0 / Atom Collector.
type RSSConfig struct {
	Slug            string
	Name            string
	Category        string
	Region          string
	Protocol        string
	DefaultCron     string
	DefaultPriority int
	Description     string
	FeedURL         string
	AuthHeader      string
	AuthToken       string
	ExternalIDRegex string
	MaxItems        int
	ExtraTags       []string
}

// RSSCollector fetches and normalizes security advisories from RSS 2.0 and Atom XML feeds.
type RSSCollector struct {
	client *collector.RateLimitedHTTPClient
	cfg    RSSConfig
	meta   collector.SourceMetadata
	idRe   *regexp.Regexp
}

// NewRSSCollector constructs a generic RSS 2.0 / Atom Collector.
func NewRSSCollector(client *collector.RateLimitedHTTPClient, cfg RSSConfig) (*RSSCollector, error) {
	slug := strings.TrimSpace(cfg.Slug)
	if slug == "" {
		slug = DefaultRSSSlug
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = slug
	}
	category := strings.TrimSpace(cfg.Category)
	if category == "" {
		category = "generic"
	}
	region := strings.ToUpper(strings.TrimSpace(cfg.Region))
	if region == "" {
		region = DefaultRegion
	}
	protocol := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if protocol != ProtocolAtom {
		protocol = ProtocolRSS
	}
	cronExpr := strings.TrimSpace(cfg.DefaultCron)
	if cronExpr == "" {
		cronExpr = DefaultRSSCron
	}
	priority := cfg.DefaultPriority
	if priority <= 0 {
		priority = 30
	}
	maxItems := cfg.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}

	var idRe *regexp.Regexp
	if pattern := strings.TrimSpace(cfg.ExternalIDRegex); pattern != "" {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid external_id_regex %q: %v", domain.ErrInvalidInput, pattern, err)
		}
		idRe = compiled
	}

	normalizedCfg := cfg
	normalizedCfg.Slug = slug
	normalizedCfg.Name = name
	normalizedCfg.Category = category
	normalizedCfg.Region = region
	normalizedCfg.Protocol = protocol
	normalizedCfg.DefaultCron = cronExpr
	normalizedCfg.DefaultPriority = priority
	normalizedCfg.MaxItems = maxItems

	desc := strings.TrimSpace(cfg.Description)
	if desc == "" {
		desc = "Config-driven RSS 2.0 / Atom security advisory collector"
	}

	return &RSSCollector{
		client: EnsureHTTPClient(client),
		cfg:    normalizedCfg,
		idRe:   idRe,
		meta: collector.SourceMetadata{
			Slug:            slug,
			Name:            name,
			Category:        category,
			Region:          region,
			Protocol:        protocol,
			DefaultCron:     cronExpr,
			DefaultPriority: priority,
			Description:     desc,
		},
	}, nil
}

// NewRSSFactory returns a collector.DynamicCollectorFactory for registering "rss" and "atom" in collector.Registry.
func NewRSSFactory(client *collector.RateLimitedHTTPClient) collector.DynamicCollectorFactory {
	httpClient := EnsureHTTPClient(client)
	return func(source *domain.Source) (collector.Collector, error) {
		if source == nil {
			return nil, fmt.Errorf("%w: source must not be nil", domain.ErrInvalidInput)
		}
		feedURL := ConfigString(source.Config, "feed_url", "url")
		if feedURL == "" {
			return nil, fmt.Errorf("%w: %s source %q requires config.feed_url", domain.ErrInvalidInput, source.Protocol, source.Slug)
		}
		region := ConfigString(source.Config, "region")
		if region == "" {
			region = source.Region
		}
		maxItems, _ := ConfigInt(source.Config, "max_items")

		return NewRSSCollector(httpClient, RSSConfig{
			Slug:            source.Slug,
			Name:            source.Name,
			Category:        source.Category,
			Region:          region,
			Protocol:        source.Protocol,
			DefaultCron:     source.ScheduleCron,
			DefaultPriority: source.PriorityRank,
			FeedURL:         feedURL,
			AuthHeader:      ConfigString(source.Config, "auth_header"),
			AuthToken:       ConfigString(source.Config, "auth_token", "token", "bearer_token"),
			ExternalIDRegex: ConfigString(source.Config, "external_id_regex"),
			MaxItems:        maxItems,
		})
	}
}

// Slug implements collector.Collector.
func (c *RSSCollector) Slug() string { return c.meta.Slug }

// Metadata implements collector.Collector.
func (c *RSSCollector) Metadata() collector.SourceMetadata { return c.meta }

// Fetch implements collector.Collector.
func (c *RSSCollector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := ConfigString(req.Config, "feed_url", "url")
	if feedURL == "" {
		feedURL = c.cfg.FeedURL
	}
	if feedURL == "" {
		return nil, nil, fmt.Errorf("%w: %s collector %q requires feed_url", domain.ErrInvalidInput, c.meta.Protocol, c.meta.Slug)
	}

	region := strings.ToUpper(ConfigString(req.Config, "region"))
	if region == "" {
		region = c.cfg.Region
	}
	authHeader := ConfigString(req.Config, "auth_header")
	if authHeader == "" {
		authHeader = c.cfg.AuthHeader
	}
	authToken := ConfigString(req.Config, "auth_token", "token", "bearer_token")
	if authToken == "" {
		authToken = c.cfg.AuthToken
	}
	maxItems := c.cfg.MaxItems
	if v, ok := ConfigInt(req.Config, "max_items"); ok && v > 0 {
		maxItems = v
	}

	idRe := c.idRe
	if pattern := ConfigString(req.Config, "external_id_regex"); pattern != "" {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid external_id_regex %q: %v", domain.ErrInvalidInput, pattern, err)
		}
		idRe = compiled
	}

	headers := BuildAuthHeaders(authHeader, authToken)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Accept"] = "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8"

	rawFeed, _, _, err := c.client.GetBytes(ctx, feedURL, headers)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch feed %s: %w", feedURL, err)
	}

	items, err := ParseFeed(rawFeed)
	if err != nil {
		return nil, nil, fmt.Errorf("parse feed %s: %w", feedURL, err)
	}

	// Sort newest-first so max_items keeps the freshest entries.
	sort.SliceStable(items, func(i, j int) bool {
		return feedItemTimestamp(items[i]).After(feedItemTimestamp(items[j]))
	})

	lastCursorTS, seenGUIDs := LoadCursorState(req.Cursor)
	maxTS := lastCursorTS

	advisories := make([]collector.NormalizedAdvisory, 0, len(items))
	for _, item := range items {
		if len(advisories) >= maxItems {
			break
		}

		itemTS := feedItemTimestamp(item)
		if !req.Since.IsZero() && !itemTS.IsZero() && itemTS.Before(req.Since.UTC()) {
			continue
		}
		if !req.Until.IsZero() && !itemTS.IsZero() && itemTS.After(req.Until.UTC()) {
			continue
		}

		guid := strings.TrimSpace(item.GUID)
		if guid == "" {
			guid = strings.TrimSpace(item.Link)
		}
		if guid == "" {
			guid = hashFallbackID(item.Title, itemTS)
		}

		if !req.IsBackfill {
			if _, seen := seenGUIDs[guid]; seen {
				continue
			}
			if !lastCursorTS.IsZero() && !itemTS.IsZero() && itemTS.Before(lastCursorTS) {
				continue
			}
		}

		adv := normalizeFeedItem(item, feedURL, region, idRe, c.cfg.ExtraTags)
		advisories = append(advisories, adv)

		seenGUIDs[guid] = struct{}{}
		if itemTS.After(maxTS) {
			maxTS = itemTS
		}
	}

	nextCursor := BuildCursorState(maxTS, seenGUIDs, DefaultMaxSeenGUIDs)
	return advisories, nextCursor, nil
}

func normalizeFeedItem(item FeedItem, feedURL, region string, idRe *regexp.Regexp, extraTags []string) collector.NormalizedAdvisory {
	title := strings.TrimSpace(HTMLToMarkdown(item.Title))
	// Strip single-line markdown escaping/newlines in title.
	title = strings.Join(strings.Fields(title), " ")

	link := ResolveURL(feedURL, item.Link)
	summaryMD := HTMLToMarkdown(item.Summary)
	contentMD := HTMLToMarkdown(item.Content)
	if contentMD == "" {
		contentMD = summaryMD
	}
	summary := TruncateSummary(summaryMD, 500)
	if summary == "" {
		summary = TruncateSummary(contentMD, 500)
	}

	extID := extractExternalID(item, link, idRe)
	if title == "" {
		title = extID
	}

	cveIDs := ingest.ExtractCVEIDs(title, summaryMD, contentMD, item.GUID, link)
	if len(cveIDs) == 0 {
		cveIDs = nil
	}

	var refs []collector.NormalizedReference
	if link != "" {
		refs = append(refs, collector.NormalizedReference{
			URL:     link,
			RefType: "advisory",
			Label:   title,
		})
	}

	pubAt := item.PublishedAt
	updAt := item.UpdatedAt
	if pubAt.IsZero() && !updAt.IsZero() {
		pubAt = updAt
	}
	if updAt.IsZero() && !pubAt.IsZero() {
		updAt = pubAt
	}

	rawJSON, _ := json.Marshal(item)

	tags := MergeTags([]string{"feed"}, item.Categories, extraTags)

	return collector.NormalizedAdvisory{
		ExternalID:      extID,
		Region:          region,
		Title:           title,
		Summary:         summary,
		ContentMarkdown: contentMD,
		SourceURL:       link,
		Severity:        string(domain.SeverityUnknown),
		Tags:            tags,
		CVEIDs:          cveIDs,
		ExtractCVEs:     true,
		References:      refs,
		PublishedAt:     pubAt,
		UpdatedAt:       updAt,
		RawPayload:      rawJSON,
	}
}

func extractExternalID(item FeedItem, resolvedLink string, idRe *regexp.Regexp) string {
	if idRe != nil {
		for _, candidate := range []string{item.GUID, resolvedLink, item.Title, item.Summary} {
			if candidate == "" {
				continue
			}
			if m := idRe.FindStringSubmatch(candidate); len(m) > 0 {
				if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
					return strings.TrimSpace(m[1])
				}
				return strings.TrimSpace(m[0])
			}
		}
	}
	if guid := strings.TrimSpace(item.GUID); guid != "" {
		return guid
	}
	if resolvedLink != "" {
		return resolvedLink
	}
	return hashFallbackID(item.Title, feedItemTimestamp(item))
}

func hashFallbackID(title string, ts time.Time) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(title) + "|" + ts.UTC().Format(time.RFC3339)))
	return "item-" + hex.EncodeToString(sum[:8])
}

func feedItemTimestamp(item FeedItem) time.Time {
	if !item.UpdatedAt.IsZero() {
		return item.UpdatedAt.UTC()
	}
	if !item.PublishedAt.IsZero() {
		return item.PublishedAt.UTC()
	}
	return time.Time{}
}

// --- XML RSS 2.0 / Atom 1.0 / RDF Parser ---

type rss2Document struct {
	Channel struct {
		Title string      `xml:"title"`
		Link  string      `xml:"link"`
		Items []rss2Item  `xml:"item"`
	} `xml:"channel"`
	// Support RSS 1.0 / RDF top-level <item> elements.
	RDFItems []rss2Item `xml:"item"`
}

type rss2Item struct {
	GUID           string   `xml:"guid"`
	Title          string   `xml:"title"`
	Link           string   `xml:"link"`
	Description    string   `xml:"description"`
	ContentEncoded string   `xml:"encoded"`
	PubDate        string   `xml:"pubDate"`
	DCDate         string   `xml:"date"`
	Updated        string   `xml:"updated"`
	Categories     []string `xml:"category"`
	Author         string   `xml:"author"`
	DCCreator      string   `xml:"creator"`
}

type atomFeed struct {
	Title   string      `xml:"title"`
	Updated string      `xml:"updated"`
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID         string         `xml:"id"`
	Title      atomText       `xml:"title"`
	Links      []atomLink     `xml:"link"`
	Summary    atomText       `xml:"summary"`
	Content    atomText       `xml:"content"`
	Published  string         `xml:"published"`
	Updated    string         `xml:"updated"`
	Categories []atomCategory `xml:"category"`
	Author     struct {
		Name string `xml:"name"`
	} `xml:"author"`
}

type atomText struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
	Inner string `xml:",innerxml"`
}

func (t atomText) String() string {
	if strings.EqualFold(strings.TrimSpace(t.Type), "xhtml") && strings.TrimSpace(t.Inner) != "" {
		return strings.TrimSpace(t.Inner)
	}
	if strings.TrimSpace(t.Value) != "" {
		return strings.TrimSpace(t.Value)
	}
	return strings.TrimSpace(t.Inner)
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

// ParseFeed parses an RSS 2.0, Atom 1.0, or RSS 1.0/RDF XML payload into normalized FeedItems.
// Exported so vendor collectors (Fortinet, F5, etc.) can reuse standard feed parsing.
func ParseFeed(raw []byte) ([]FeedItem, error) {
	trimmed := bytes.TrimSpace(raw)
	// Strip UTF-8 BOM if present.
	trimmed = bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, errors.New("empty XML feed")
	}

	rootName, err := detectXMLRootLocalName(trimmed)
	if err != nil {
		return nil, fmt.Errorf("detect XML root element: %w", err)
	}

	switch strings.ToLower(rootName) {
	case "feed":
		var doc atomFeed
		if err := decodeXMLPermissive(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode Atom feed: %w", err)
		}
		return convertAtomEntries(doc.Entries), nil

	case "rss", "rdf":
		var doc rss2Document
		if err := decodeXMLPermissive(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode RSS feed: %w", err)
		}
		rawItems := doc.Channel.Items
		if len(rawItems) == 0 && len(doc.RDFItems) > 0 {
			rawItems = doc.RDFItems
		}
		return convertRSSItems(rawItems), nil

	default:
		return nil, fmt.Errorf("unsupported feed root element <%s> (expected <rss>, <feed>, or <RDF>)", rootName)
	}
}

func detectXMLRootLocalName(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", errors.New("no root element found")
			}
			return "", err
		}
		if start, ok := tok.(xml.StartElement); ok {
			return start.Name.Local, nil
		}
	}
}

func decodeXMLPermissive(raw []byte, dst any) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	return dec.Decode(dst)
}

func convertRSSItems(items []rss2Item) []FeedItem {
	out := make([]FeedItem, 0, len(items))
	for _, it := range items {
		pubTS, _ := ParseTimestamp(it.PubDate)
		if pubTS.IsZero() {
			pubTS, _ = ParseTimestamp(it.DCDate)
		}
		updTS, _ := ParseTimestamp(it.Updated)
		if updTS.IsZero() {
			updTS = pubTS
		}
		if pubTS.IsZero() {
			pubTS = updTS
		}

		content := strings.TrimSpace(it.ContentEncoded)
		summary := strings.TrimSpace(it.Description)
		if content == "" {
			content = summary
		}

		author := strings.TrimSpace(it.Author)
		if author == "" {
			author = strings.TrimSpace(it.DCCreator)
		}

		cats := make([]string, 0, len(it.Categories))
		for _, c := range it.Categories {
			if trimmed := strings.TrimSpace(c); trimmed != "" {
				cats = append(cats, trimmed)
			}
		}

		out = append(out, FeedItem{
			GUID:        strings.TrimSpace(it.GUID),
			Title:       strings.TrimSpace(it.Title),
			Link:        strings.TrimSpace(it.Link),
			Summary:     summary,
			Content:     content,
			PublishedAt: pubTS,
			UpdatedAt:   updTS,
			Categories:  cats,
			Author:      author,
		})
	}
	return out
}

func convertAtomEntries(entries []atomEntry) []FeedItem {
	out := make([]FeedItem, 0, len(entries))
	for _, e := range entries {
		pubTS, _ := ParseTimestamp(e.Published)
		updTS, _ := ParseTimestamp(e.Updated)
		if pubTS.IsZero() {
			pubTS = updTS
		}
		if updTS.IsZero() {
			updTS = pubTS
		}

		link := selectAtomLink(e.Links)
		summary := e.Summary.String()
		content := e.Content.String()
		if content == "" {
			content = summary
		}

		cats := make([]string, 0, len(e.Categories))
		for _, c := range e.Categories {
			val := strings.TrimSpace(c.Term)
			if val == "" {
				val = strings.TrimSpace(c.Label)
			}
			if val != "" {
				cats = append(cats, val)
			}
		}

		out = append(out, FeedItem{
			GUID:        strings.TrimSpace(e.ID),
			Title:       e.Title.String(),
			Link:        link,
			Summary:     summary,
			Content:     content,
			PublishedAt: pubTS,
			UpdatedAt:   updTS,
			Categories:  cats,
			Author:      strings.TrimSpace(e.Author.Name),
		})
	}
	return out
}

func selectAtomLink(links []atomLink) string {
	for _, l := range links {
		rel := strings.ToLower(strings.TrimSpace(l.Rel))
		if (rel == "" || rel == "alternate") && strings.TrimSpace(l.Href) != "" {
			return strings.TrimSpace(l.Href)
		}
	}
	for _, l := range links {
		if strings.TrimSpace(l.Href) != "" {
			return strings.TrimSpace(l.Href)
		}
	}
	return ""
}

// --- Clean HTML-to-Markdown Converter (stdlib only) ---

var (
	reHTMLComment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	reHTMLScript    = regexp.MustCompile(`(?is)<(script|style|noscript|svg|iframe)\b[^>]*>.*?</(script|style|noscript|svg|iframe)>`)
	reHTMLHeading   = regexp.MustCompile(`(?is)<h([1-6])\b[^>]*>(.*?)</h[1-6]>`)
	reHTMLAnchor    = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>`)
	reHTMLPre       = regexp.MustCompile(`(?is)<pre\b[^>]*>(.*?)</pre>`)
	reHTMLCode      = regexp.MustCompile(`(?is)<code\b[^>]*>(.*?)</code>`)
	reHTMLStrong    = regexp.MustCompile(`(?is)<(strong|b)\b[^>]*>(.*?)</(strong|b)>`)
	reHTMLEm        = regexp.MustCompile(`(?is)<(em|i)\b[^>]*>(.*?)</(em|i)>`)
	reHTMLLI        = regexp.MustCompile(`(?is)<li\b[^>]*>(.*?)</li>`)
	reHTMLBR        = regexp.MustCompile(`(?i)<br\s*/?>`)
	reHTMLHR        = regexp.MustCompile(`(?i)<hr\s*/?>`)
	reHTMLTableRow  = regexp.MustCompile(`(?is)<tr\b[^>]*>(.*?)</tr>`)
	reHTMLTableCell = regexp.MustCompile(`(?is)<t[hd]\b[^>]*>(.*?)</t[hd]>`)
	reHTMLBlockTag  = regexp.MustCompile(`(?i)</?(p|div|section|article|header|footer|main|aside|ul|ol|table|thead|tbody|tfoot|blockquote|dl|dt|dd)\b[^>]*>`)
	reHTMLAnyTag    = regexp.MustCompile(`(?s)<[^>]+>`)
	reMultiBlank    = regexp.MustCompile(`\n{3,}`)
	reMultiSpaces   = regexp.MustCompile(`[ \t]{2,}`)
)

// HTMLToMarkdown converts an HTML fragment or document into clean, readable Markdown.
// Exported so vendor collectors (Fortinet, F5, etc.) reuse a single consistent sanitizer.
func HTMLToMarkdown(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	// Strip non-content elements first.
	s = reHTMLComment.ReplaceAllString(s, "")
	s = reHTMLScript.ReplaceAllString(s, "")

	// Preformatted blocks.
	s = reHTMLPre.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLPre.FindStringSubmatch(m)
		if len(sub) < 2 {
			return ""
		}
		inner := html.UnescapeString(stripInlineTags(sub[1]))
		inner = strings.Trim(inner, "\n")
		if inner == "" {
			return ""
		}
		return "\n\n```\n" + inner + "\n```\n\n"
	})

	// Inline formatting before block/list/table conversion so nested formatting inside <li>/<td>/<hN> is preserved.
	s = reHTMLCode.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLCode.FindStringSubmatch(m)
		if len(sub) < 2 {
			return ""
		}
		inner := cleanInlineText(sub[1])
		if inner == "" {
			return ""
		}
		return "`" + inner + "`"
	})
	s = reHTMLStrong.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLStrong.FindStringSubmatch(m)
		if len(sub) < 3 {
			return ""
		}
		inner := cleanInlineText(sub[2])
		if inner == "" {
			return ""
		}
		return "**" + inner + "**"
	})
	s = reHTMLEm.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLEm.FindStringSubmatch(m)
		if len(sub) < 3 {
			return ""
		}
		inner := cleanInlineText(sub[2])
		if inner == "" {
			return ""
		}
		return "*" + inner + "*"
	})

	// Links.
	s = reHTMLAnchor.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLAnchor.FindStringSubmatch(m)
		if len(sub) < 5 {
			return ""
		}
		href := strings.TrimSpace(sub[1])
		if href == "" {
			href = strings.TrimSpace(sub[2])
		}
		if href == "" {
			href = strings.TrimSpace(sub[3])
		}
		href = html.UnescapeString(href)
		label := cleanInlineText(sub[4])
		if href == "" || strings.HasPrefix(strings.ToLower(href), "javascript:") {
			return label
		}
		if label == "" || label == href {
			return href
		}
		return fmt.Sprintf("[%s](%s)", label, href)
	})

	// Headings h1-h6.
	s = reHTMLHeading.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLHeading.FindStringSubmatch(m)
		if len(sub) < 3 {
			return ""
		}
		level := int(sub[1][0] - '0')
		if level < 1 || level > 6 {
			level = 2
		}
		text := cleanInlineText(sub[2])
		if text == "" {
			return ""
		}
		return "\n\n" + strings.Repeat("#", level) + " " + text + "\n\n"
	})

	// Table rows -> pipe-separated Markdown lines.
	s = reHTMLTableRow.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLTableRow.FindStringSubmatch(m)
		if len(sub) < 2 {
			return ""
		}
		cells := reHTMLTableCell.FindAllStringSubmatch(sub[1], -1)
		if len(cells) == 0 {
			return ""
		}
		cols := make([]string, 0, len(cells))
		for _, c := range cells {
			cols = append(cols, cleanInlineText(c[1]))
		}
		return "\n| " + strings.Join(cols, " | ") + " |\n"
	})

	// List items.
	s = reHTMLLI.ReplaceAllStringFunc(s, func(m string) string {
		sub := reHTMLLI.FindStringSubmatch(m)
		if len(sub) < 2 {
			return ""
		}
		text := cleanInlineText(sub[1])
		if text == "" {
			return ""
		}
		return "\n- " + text
	})

	// Line breaks, horizontal rules, and block separators.
	s = reHTMLBR.ReplaceAllString(s, "\n")
	s = reHTMLHR.ReplaceAllString(s, "\n\n---\n\n")
	s = reHTMLBlockTag.ReplaceAllString(s, "\n\n")

	// Strip any remaining HTML tags and unescape HTML entities.
	s = reHTMLAnyTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)

	// Normalize whitespace line-by-line while preserving fenced code blocks.
	lines := strings.Split(s, "\n")
	outLines := make([]string, 0, len(lines))
	inCode := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCode = !inCode
			outLines = append(outLines, trimmed)
			continue
		}
		if inCode {
			outLines = append(outLines, strings.TrimRight(line, " \t"))
			continue
		}
		collapsed := reMultiSpaces.ReplaceAllString(trimmed, " ")
		outLines = append(outLines, collapsed)
	}

	result := strings.Join(outLines, "\n")
	result = reMultiBlank.ReplaceAllString(result, "\n\n")
	return strings.TrimSpace(result)
}

func stripInlineTags(raw string) string {
	return reHTMLAnyTag.ReplaceAllString(raw, "")
}

func cleanInlineText(raw string) string {
	s := reHTMLBR.ReplaceAllString(raw, " ")
	s = reHTMLAnyTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}
