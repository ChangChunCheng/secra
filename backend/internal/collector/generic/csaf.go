package generic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// ProtocolCSAF20 is the canonical protocol identifier for CSAF 2.0 feeds in Registry and sources.protocol.
	ProtocolCSAF20 = "csaf_2_0"
	// DefaultCSAFSlug is the default slug for a standalone generic CSAF collector.
	DefaultCSAFSlug = "csaf-generic"
	// DefaultCSAFCron is the default polling schedule for generic CSAF 2.0 feeds.
	DefaultCSAFCron = "0 0 */2 * * *"
)

// CSAFParseOptions supplies source-level context when normalizing a CSAF 2.0 JSON document.
type CSAFParseOptions struct {
	Region        string
	SourceURL     string
	DefaultVendor string
	ExtraTags     []string
}

// CSAFConfig configures a generic CSAF 2.0 Collector.
type CSAFConfig struct {
	Slug            string
	Name            string
	Category        string
	Region          string
	DefaultCron     string
	DefaultPriority int
	Description     string
	FeedURL         string
	AuthHeader      string
	AuthToken       string
	DefaultVendor   string
	MaxItems        int
	ExtraTags       []string
}

// CSAFCollector fetches and normalizes advisories from CSAF 2.0 sources
// (provider-metadata.json, ROLIE feeds, JSON indexes, or direct CSAF 2.0 documents).
type CSAFCollector struct {
	client *collector.RateLimitedHTTPClient
	cfg    CSAFConfig
	meta   collector.SourceMetadata
}

// NewCSAFCollector constructs a generic CSAF 2.0 Collector.
func NewCSAFCollector(client *collector.RateLimitedHTTPClient, cfg CSAFConfig) (*CSAFCollector, error) {
	slug := strings.TrimSpace(cfg.Slug)
	if slug == "" {
		slug = DefaultCSAFSlug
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
	cronExpr := strings.TrimSpace(cfg.DefaultCron)
	if cronExpr == "" {
		cronExpr = DefaultCSAFCron
	}
	priority := cfg.DefaultPriority
	if priority <= 0 {
		priority = 25
	}
	maxItems := cfg.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}

	normalizedCfg := cfg
	normalizedCfg.Slug = slug
	normalizedCfg.Name = name
	normalizedCfg.Category = category
	normalizedCfg.Region = region
	normalizedCfg.DefaultCron = cronExpr
	normalizedCfg.DefaultPriority = priority
	normalizedCfg.MaxItems = maxItems

	desc := strings.TrimSpace(cfg.Description)
	if desc == "" {
		desc = "Standards-compliant CSAF 2.0 / ROLIE security advisory collector"
	}

	return &CSAFCollector{
		client: EnsureHTTPClient(client),
		cfg:    normalizedCfg,
		meta: collector.SourceMetadata{
			Slug:            slug,
			Name:            name,
			Category:        category,
			Region:          region,
			Protocol:        ProtocolCSAF20,
			DefaultCron:     cronExpr,
			DefaultPriority: priority,
			Description:     desc,
		},
	}, nil
}

// NewCSAFFactory returns a collector.DynamicCollectorFactory for registering "csaf_2_0" in collector.Registry.
func NewCSAFFactory(client *collector.RateLimitedHTTPClient) collector.DynamicCollectorFactory {
	httpClient := EnsureHTTPClient(client)
	return func(source *domain.Source) (collector.Collector, error) {
		if source == nil {
			return nil, fmt.Errorf("%w: source must not be nil", domain.ErrInvalidInput)
		}
		feedURL := ConfigString(source.Config, "feed_url", "url", "provider_metadata_url")
		if feedURL == "" {
			return nil, fmt.Errorf("%w: csaf_2_0 source %q requires config.feed_url", domain.ErrInvalidInput, source.Slug)
		}
		region := ConfigString(source.Config, "region")
		if region == "" {
			region = source.Region
		}
		maxItems, _ := ConfigInt(source.Config, "max_items")

		return NewCSAFCollector(httpClient, CSAFConfig{
			Slug:            source.Slug,
			Name:            source.Name,
			Category:        source.Category,
			Region:          region,
			DefaultCron:     source.ScheduleCron,
			DefaultPriority: source.PriorityRank,
			FeedURL:         feedURL,
			AuthHeader:      ConfigString(source.Config, "auth_header"),
			AuthToken:       ConfigString(source.Config, "auth_token", "token", "bearer_token"),
			DefaultVendor:   ConfigString(source.Config, "default_vendor", "vendor"),
			MaxItems:        maxItems,
		})
	}
}

// Slug implements collector.Collector.
func (c *CSAFCollector) Slug() string { return c.meta.Slug }

// Metadata implements collector.Collector.
func (c *CSAFCollector) Metadata() collector.SourceMetadata { return c.meta }

// Fetch implements collector.Collector.
func (c *CSAFCollector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := ConfigString(req.Config, "feed_url", "url", "provider_metadata_url")
	if feedURL == "" {
		feedURL = c.cfg.FeedURL
	}
	if feedURL == "" {
		return nil, nil, fmt.Errorf("%w: csaf_2_0 collector %q requires feed_url", domain.ErrInvalidInput, c.meta.Slug)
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
	defaultVendor := ConfigString(req.Config, "default_vendor", "vendor")
	if defaultVendor == "" {
		defaultVendor = c.cfg.DefaultVendor
	}
	maxItems := c.cfg.MaxItems
	if v, ok := ConfigInt(req.Config, "max_items"); ok && v > 0 {
		maxItems = v
	}

	headers := BuildAuthHeaders(authHeader, authToken)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Accept"] = "application/json"

	rawRoot, _, _, err := c.client.GetBytes(ctx, feedURL, headers)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch CSAF entrypoint %s: %w", feedURL, err)
	}

	candidates, inlineDocs, err := c.resolveCSAFEntrypoint(ctx, feedURL, rawRoot, headers)
	if err != nil {
		return nil, nil, err
	}

	lastCursorTS, seenIDs := LoadCursorState(req.Cursor)
	effectiveSince := lastCursorTS
	if !req.Since.IsZero() && (req.IsBackfill || effectiveSince.IsZero() || req.Since.After(effectiveSince)) {
		effectiveSince = req.Since.UTC()
	}

	// Sort candidates newest-first so max_items keeps the freshest advisories.
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Timestamp.After(candidates[j].Timestamp)
	})

	parseOpts := CSAFParseOptions{
		Region:        region,
		DefaultVendor: defaultVendor,
		ExtraTags:     c.cfg.ExtraTags,
	}

	advisories := make([]collector.NormalizedAdvisory, 0)
	maxTS := lastCursorTS
	var fetchErrors []error

	processDoc := func(raw []byte, docURL, fallbackID string, entryTS time.Time) bool {
		opts := parseOpts
		opts.SourceURL = docURL
		adv, parseErr := ParseCSAFDocument(raw, opts)
		if parseErr != nil {
			fetchErrors = append(fetchErrors, fmt.Errorf("parse CSAF document %s: %w", docURL, parseErr))
			return false
		}
		if adv.ExternalID == "" {
			adv.ExternalID = fallbackID
		}
		advTS := adv.UpdatedAt
		if advTS.IsZero() {
			advTS = adv.PublishedAt
		}
		if advTS.IsZero() {
			advTS = entryTS
		}

		// Filter against explicit date bounds.
		if !req.Since.IsZero() && !advTS.IsZero() && advTS.Before(req.Since.UTC()) {
			return false
		}
		if !req.Until.IsZero() && !advTS.IsZero() && advTS.After(req.Until.UTC()) {
			return false
		}

		dedupKey := csafDedupKey(adv.ExternalID, advTS)
		if !req.IsBackfill {
			if _, alreadySeen := seenIDs[dedupKey]; alreadySeen {
				return false
			}
			if !lastCursorTS.IsZero() && !advTS.IsZero() && advTS.Before(lastCursorTS) {
				return false
			}
		}

		advisories = append(advisories, adv)
		seenIDs[dedupKey] = struct{}{}
		if adv.ExternalID != "" {
			seenIDs[adv.ExternalID] = struct{}{}
		}
		if advTS.After(maxTS) {
			maxTS = advTS
		}
		return true
	}

	// Process any inline CSAF documents first (direct single-document URL or inline array).
	for _, inline := range inlineDocs {
		if len(advisories) >= maxItems {
			break
		}
		processDoc(inline.Raw, inline.URL, inline.ID, inline.Timestamp)
	}

	// Fetch remote CSAF documents referenced by ROLIE feeds or JSON index.
	attemptedRemote := 0
	for _, cand := range candidates {
		if len(advisories) >= maxItems {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		// Fast-path pre-filtering using ROLIE entry metadata before downloading the CSAF JSON.
		if !cand.Timestamp.IsZero() {
			if !effectiveSince.IsZero() && cand.Timestamp.Before(effectiveSince) {
				continue
			}
			if !req.Until.IsZero() && cand.Timestamp.After(req.Until.UTC()) {
				continue
			}
		}
		if !req.IsBackfill && cand.ID != "" {
			if _, seen := seenIDs[csafDedupKey(cand.ID, cand.Timestamp)]; seen {
				continue
			}
			if cand.Timestamp.IsZero() {
				if _, seen := seenIDs[cand.ID]; seen {
					continue
				}
			}
		}

		attemptedRemote++
		docBytes, _, _, getErr := c.client.GetBytes(ctx, cand.URL, headers)
		if getErr != nil {
			fetchErrors = append(fetchErrors, fmt.Errorf("fetch CSAF document %s: %w", cand.URL, getErr))
			continue
		}
		processDoc(docBytes, cand.URL, cand.ID, cand.Timestamp)
	}

	if len(advisories) == 0 && len(fetchErrors) > 0 && (attemptedRemote > 0 || len(inlineDocs) > 0) {
		return nil, nil, fmt.Errorf("all CSAF advisory fetches failed (%d errors); first error: %w", len(fetchErrors), fetchErrors[0])
	}

	nextCursor := BuildCursorState(maxTS, seenIDs, DefaultMaxSeenGUIDs)
	return advisories, nextCursor, nil
}

type csafCandidate struct {
	ID        string
	URL       string
	Timestamp time.Time
}

type csafInlineDoc struct {
	ID        string
	URL       string
	Timestamp time.Time
	Raw       json.RawMessage
}

func (c *CSAFCollector) resolveCSAFEntrypoint(ctx context.Context, entryURL string, raw []byte, headers map[string]string) ([]csafCandidate, []csafInlineDoc, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, fmt.Errorf("empty CSAF response from %s", entryURL)
	}

	// Case 1: JSON array (list of URLs, list of index objects, or list of inline CSAF documents).
	if trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return nil, nil, fmt.Errorf("decode CSAF JSON array from %s: %w", entryURL, err)
		}
		return parseCSAFIndexArray(entryURL, elems)
	}

	// Case 2: JSON object — distinguish provider-metadata.json, ROLIE feed, direct CSAF document, or index object.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, nil, fmt.Errorf("decode CSAF JSON object from %s: %w", entryURL, err)
	}

	// 2a: provider-metadata.json
	if _, hasDist := probe["distributions"]; hasDist {
		return c.resolveProviderMetadata(ctx, entryURL, trimmed, headers)
	}

	// 2b: ROLIE feed JSON
	if _, hasFeed := probe["feed"]; hasFeed {
		cands, err := parseROLIEFeed(entryURL, trimmed)
		return cands, nil, err
	}

	// 2c: Direct CSAF 2.0 document
	if _, hasDoc := probe["document"]; hasDoc {
		return nil, []csafInlineDoc{{URL: entryURL, Raw: trimmed}}, nil
	}

	// 2d: Generic JSON index object containing "advisories", "items", "entries", or "urls"
	for _, key := range []string{"advisories", "items", "entries", "urls"} {
		if listRaw, ok := probe[key]; ok {
			var elems []json.RawMessage
			if err := json.Unmarshal(listRaw, &elems); err == nil {
				return parseCSAFIndexArray(entryURL, elems)
			}
		}
	}

	return nil, nil, fmt.Errorf("unrecognized CSAF JSON structure at %s", entryURL)
}

type providerMetadataDoc struct {
	CanonicalURL  string `json:"canonical_url"`
	Distributions []struct {
		DirectoryURL string `json:"directory_url"`
		ROLIE        *struct {
			Feeds []struct {
				Summary  string `json:"summary"`
				TLPLabel string `json:"tlp_label"`
				URL      string `json:"url"`
			} `json:"feeds"`
		} `json:"rolie"`
	} `json:"distributions"`
}

func (c *CSAFCollector) resolveProviderMetadata(ctx context.Context, metaURL string, raw []byte, headers map[string]string) ([]csafCandidate, []csafInlineDoc, error) {
	var meta providerMetadataDoc
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, nil, fmt.Errorf("decode provider-metadata.json from %s: %w", metaURL, err)
	}

	var rolieURLs []string
	seenFeeds := make(map[string]struct{})
	for _, dist := range meta.Distributions {
		if dist.ROLIE == nil {
			continue
		}
		for _, feed := range dist.ROLIE.Feeds {
			resolved := ResolveURL(metaURL, feed.URL)
			if resolved == "" {
				continue
			}
			if _, dup := seenFeeds[resolved]; dup {
				continue
			}
			seenFeeds[resolved] = struct{}{}
			rolieURLs = append(rolieURLs, resolved)
		}
	}

	if len(rolieURLs) == 0 {
		return nil, nil, fmt.Errorf("no ROLIE feeds declared in CSAF provider-metadata.json at %s", metaURL)
	}

	var allCandidates []csafCandidate
	seenDocs := make(map[string]struct{})
	var feedErrs []error

	for _, rolieURL := range rolieURLs {
		feedBytes, _, _, err := c.client.GetBytes(ctx, rolieURL, headers)
		if err != nil {
			feedErrs = append(feedErrs, fmt.Errorf("fetch ROLIE feed %s: %w", rolieURL, err))
			continue
		}
		cands, err := parseROLIEFeed(rolieURL, feedBytes)
		if err != nil {
			feedErrs = append(feedErrs, err)
			continue
		}
		for _, cand := range cands {
			if _, dup := seenDocs[cand.URL]; dup {
				continue
			}
			seenDocs[cand.URL] = struct{}{}
			allCandidates = append(allCandidates, cand)
		}
	}

	if len(allCandidates) == 0 && len(feedErrs) > 0 {
		return nil, nil, feedErrs[0]
	}
	return allCandidates, nil, nil
}

type rolieFeedEnvelope struct {
	Feed struct {
		ID      string       `json:"id"`
		Title   string       `json:"title"`
		Updated string       `json:"updated"`
		Entry   []rolieEntry `json:"entry"`
	} `json:"feed"`
}

type rolieEntry struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Published string          `json:"published"`
	Updated   string          `json:"updated"`
	Link      []rolieLink     `json:"link"`
	Content   *rolieContent   `json:"content"`
	Summary   json.RawMessage `json:"summary"`
}

type rolieLink struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
	Type string `json:"type"`
}

type rolieContent struct {
	Type string `json:"type"`
	Src  string `json:"src"`
}

func parseROLIEFeed(feedURL string, raw []byte) ([]csafCandidate, error) {
	var env rolieFeedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode ROLIE feed %s: %w", feedURL, err)
	}

	out := make([]csafCandidate, 0, len(env.Feed.Entry))
	seen := make(map[string]struct{}, len(env.Feed.Entry))
	for _, entry := range env.Feed.Entry {
		docURL := extractROLIEEntryURL(feedURL, entry)
		if docURL == "" {
			continue
		}
		if _, dup := seen[docURL]; dup {
			continue
		}
		seen[docURL] = struct{}{}

		var ts time.Time
		if t, ok := ParseTimestamp(entry.Updated); ok {
			ts = t
		} else if t, ok := ParseTimestamp(entry.Published); ok {
			ts = t
		}
		out = append(out, csafCandidate{
			ID:        strings.TrimSpace(entry.ID),
			URL:       docURL,
			Timestamp: ts,
		})
	}
	return out, nil
}

func extractROLIEEntryURL(feedURL string, entry rolieEntry) string {
	if entry.Content != nil && strings.TrimSpace(entry.Content.Src) != "" {
		return ResolveURL(feedURL, entry.Content.Src)
	}
	for _, link := range entry.Link {
		if strings.EqualFold(link.Rel, "self") && strings.TrimSpace(link.Href) != "" {
			return ResolveURL(feedURL, link.Href)
		}
	}
	for _, link := range entry.Link {
		if strings.Contains(strings.ToLower(link.Type), "json") || strings.HasSuffix(strings.ToLower(link.Href), ".json") {
			if strings.TrimSpace(link.Href) != "" {
				return ResolveURL(feedURL, link.Href)
			}
		}
	}
	for _, link := range entry.Link {
		if strings.TrimSpace(link.Href) != "" {
			return ResolveURL(feedURL, link.Href)
		}
	}
	return ""
}

func parseCSAFIndexArray(baseURL string, elems []json.RawMessage) ([]csafCandidate, []csafInlineDoc, error) {
	var cands []csafCandidate
	var inline []csafInlineDoc
	for _, elem := range elems {
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) == 0 {
			continue
		}
		if trimmed[0] == '"' {
			var u string
			if err := json.Unmarshal(trimmed, &u); err == nil {
				if resolved := ResolveURL(baseURL, u); resolved != "" {
					cands = append(cands, csafCandidate{URL: resolved})
				}
			}
			continue
		}
		if trimmed[0] == '{' {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &obj); err != nil {
				continue
			}
			if _, hasDoc := obj["document"]; hasDoc {
				inline = append(inline, csafInlineDoc{URL: baseURL, Raw: trimmed})
				continue
			}
			var item struct {
				ID        string `json:"id"`
				URL       string `json:"url"`
				Href      string `json:"href"`
				Src       string `json:"src"`
				Updated   string `json:"updated"`
				Published string `json:"published"`
			}
			if err := json.Unmarshal(trimmed, &item); err == nil {
				target := item.URL
				if target == "" {
					target = item.Href
				}
				if target == "" {
					target = item.Src
				}
				if resolved := ResolveURL(baseURL, target); resolved != "" {
					var ts time.Time
					if t, ok := ParseTimestamp(item.Updated); ok {
						ts = t
					} else if t, ok := ParseTimestamp(item.Published); ok {
						ts = t
					}
					cands = append(cands, csafCandidate{
						ID:        strings.TrimSpace(item.ID),
						URL:       resolved,
						Timestamp: ts,
					})
				}
			}
		}
	}
	return cands, inline, nil
}

func csafDedupKey(externalID string, ts time.Time) string {
	id := strings.TrimSpace(externalID)
	if ts.IsZero() {
		return id
	}
	return id + "@" + ts.UTC().Format(time.RFC3339)
}

// --- CSAF 2.0 Document Schema & Parser ---

type csafDocument struct {
	Document        csafDocumentMeta    `json:"document"`
	ProductTree     *csafProductTree    `json:"product_tree"`
	Vulnerabilities []csafVulnerability `json:"vulnerabilities"`
}

type csafDocumentMeta struct {
	Category          string                 `json:"category"`
	CSAFVersion       string                 `json:"csaf_version"`
	Title             string                 `json:"title"`
	Lang              string                 `json:"lang"`
	AggregateSeverity *csafAggregateSeverity `json:"aggregate_severity"`
	Publisher         *csafPublisher         `json:"publisher"`
	Tracking          csafTracking           `json:"tracking"`
	Notes             []csafNote             `json:"notes"`
	References        []csafReference        `json:"references"`
}

type csafAggregateSeverity struct {
	Namespace string `json:"namespace"`
	Text      string `json:"text"`
}

type csafPublisher struct {
	Category  string `json:"category"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type csafTracking struct {
	ID                 string `json:"id"`
	Status             string `json:"status"`
	Version            string `json:"version"`
	InitialReleaseDate string `json:"initial_release_date"`
	CurrentReleaseDate string `json:"current_release_date"`
}

type csafNote struct {
	Category string `json:"category"`
	Title    string `json:"title"`
	Text     string `json:"text"`
	Audience string `json:"audience"`
}

type csafReference struct {
	Category string `json:"category"`
	Summary  string `json:"summary"`
	URL      string `json:"url"`
}

type csafProductTree struct {
	Branches         []csafBranch          `json:"branches"`
	FullProductNames []csafFullProductName `json:"full_product_names"`
	Relationships    []csafRelationship    `json:"relationships"`
	ProductGroups    []csafProductGroup    `json:"product_groups"`
}

type csafBranch struct {
	Category string               `json:"category"`
	Name     string               `json:"name"`
	Branches []csafBranch         `json:"branches"`
	Product  *csafFullProductName `json:"product"`
}

type csafFullProductName struct {
	Name                        string                        `json:"name"`
	ProductID                   string                        `json:"product_id"`
	ProductIdentificationHelper *csafProductIdentificationHlp `json:"product_identification_helper"`
}

type csafProductIdentificationHlp struct {
	CPE          string   `json:"cpe"`
	PURL         string   `json:"purl"`
	ModelNumbers []string `json:"model_numbers"`
	SKUs         []string `json:"skus"`
}

type csafRelationship struct {
	Category                   string              `json:"category"`
	FullProductName            csafFullProductName `json:"full_product_name"`
	ProductReference           string              `json:"product_reference"`
	RelatesToProductReference  string              `json:"relates_to_product_reference"`
}

type csafProductGroup struct {
	GroupID    string   `json:"group_id"`
	Summary    string   `json:"summary"`
	ProductIDs []string `json:"product_ids"`
}

type csafVulnerability struct {
	CVE           string             `json:"cve"`
	Title         string             `json:"title"`
	CWE           *csafCWE           `json:"cwe"`
	Notes         []csafNote         `json:"notes"`
	ProductStatus *csafProductStatus `json:"product_status"`
	Scores        []csafScore        `json:"scores"`
	Remediations  []csafRemediation  `json:"remediations"`
	References    []csafReference    `json:"references"`
	IDs           []struct {
		SystemName string `json:"system_name"`
		Text       string `json:"text"`
	} `json:"ids"`
}

type csafCWE struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type csafProductStatus struct {
	KnownAffected      []string `json:"known_affected"`
	FirstAffected      []string `json:"first_affected"`
	LastAffected       []string `json:"last_affected"`
	UnderInvestigation []string `json:"under_investigation"`
	Fixed              []string `json:"fixed"`
	FirstFixed         []string `json:"first_fixed"`
	KnownNotAffected   []string `json:"known_not_affected"`
}

type csafScore struct {
	Products []string   `json:"products"`
	CVSSV2   *csafCVSS2 `json:"cvss_v2"`
	CVSSV3   *csafCVSS3 `json:"cvss_v3"`
	CVSSV4   *csafCVSS4 `json:"cvss_v4"`
}

type csafCVSS2 struct {
	Version      string   `json:"version"`
	VectorString string   `json:"vectorString"`
	BaseScore    *float64 `json:"baseScore"`
}

type csafCVSS3 struct {
	Version      string   `json:"version"`
	VectorString string   `json:"vectorString"`
	BaseScore    *float64 `json:"baseScore"`
	BaseSeverity string   `json:"baseSeverity"`
}

type csafCVSS4 struct {
	Version      string   `json:"version"`
	VectorString string   `json:"vectorString"`
	BaseScore    *float64 `json:"baseScore"`
	BaseSeverity string   `json:"baseSeverity"`
}

type csafRemediation struct {
	Category        string   `json:"category"`
	Details         string   `json:"details"`
	URL             string   `json:"url"`
	ProductIDs      []string `json:"product_ids"`
	GroupIDs        []string `json:"group_ids"`
	RestartRequired *struct {
		Category string `json:"category"`
		Details  string `json:"details"`
	} `json:"restart_required"`
}

type resolvedCSAFProduct struct {
	ProductID    string
	Name         string
	Vendor       string
	Product      string
	Version      string
	VersionRange string
	CPE          string
	PURL         string
	Ecosystem    string
}

type branchContext struct {
	Vendor       string
	ProductFam   string
	ProductName  string
	Version      string
	VersionRange string
}

// ParseCSAFDocument parses a standards-compliant CSAF 2.0 JSON payload into a collector.NormalizedAdvisory.
// Exported so Cisco and any custom CSAF 2.0 vendor collector can reuse it directly.
func ParseCSAFDocument(raw []byte, opts CSAFParseOptions) (collector.NormalizedAdvisory, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return collector.NormalizedAdvisory{}, errors.New("empty CSAF document")
	}

	var doc csafDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return collector.NormalizedAdvisory{}, fmt.Errorf("unmarshal CSAF 2.0 JSON: %w", err)
	}

	externalID := strings.TrimSpace(doc.Document.Tracking.ID)
	title := strings.TrimSpace(doc.Document.Title)
	if externalID == "" && title == "" {
		return collector.NormalizedAdvisory{}, errors.New("CSAF document missing document.tracking.id and document.title")
	}
	if externalID == "" {
		externalID = NormalizeIdentifier(title)
	}
	if title == "" {
		title = externalID
	}

	region := strings.ToUpper(strings.TrimSpace(opts.Region))
	if region == "" {
		region = DefaultRegion
	}

	defaultVendor := strings.TrimSpace(opts.DefaultVendor)
	if defaultVendor == "" && doc.Document.Publisher != nil {
		defaultVendor = extractVendorFromPublisher(doc.Document.Publisher.Name)
	}

	publishedAt, _ := ParseTimestamp(doc.Document.Tracking.InitialReleaseDate)
	updatedAt, _ := ParseTimestamp(doc.Document.Tracking.CurrentReleaseDate)
	if publishedAt.IsZero() && !updatedAt.IsZero() {
		publishedAt = updatedAt
	}
	if updatedAt.IsZero() && !publishedAt.IsZero() {
		updatedAt = publishedAt
	}

	summary, contentMD := extractCSAFNotes(doc.Document.Notes, doc.Vulnerabilities)

	// Resolve product_tree (full_product_names, recursive branches, relationships).
	products := resolveCSAFProductTree(doc.ProductTree, defaultVendor)

	// Extract CVE IDs, CWEs, highest CVSS score/severity, affected packages, remediations, and references.
	cveSet := make(map[string]struct{})
	cweInputs := make([]string, 0)

	var (
		bestScore      *float64
		bestVector     string
		bestVersionPri int // 40 for v4.0, 31 for v3.1, 30 for v3.0, 20 for v2.0
		bestSeverity   string
	)

	if doc.Document.AggregateSeverity != nil {
		if sev := NormalizeSeverity(doc.Document.AggregateSeverity.Text); sev != "" {
			bestSeverity = sev
		}
	}

	considerScore := func(score *float64, vector, severityText string, verPri int) {
		sev := NormalizeSeverity(severityText)
		if score != nil {
			s := *score
			if sev == "" {
				sev = SeverityFromCVSS(s)
			}
			better := false
			if bestScore == nil {
				better = true
			} else if s > *bestScore {
				better = true
			} else if s == *bestScore && verPri > bestVersionPri {
				better = true
			}
			if better {
				val := s
				bestScore = &val
				bestVector = strings.TrimSpace(vector)
				bestVersionPri = verPri
			}
		}
		if sev != "" && SeverityRank(sev) > SeverityRank(bestSeverity) {
			bestSeverity = sev
		}
	}

	var (
		affectedIDs     = make(map[string]struct{})
		fixedIDs        = make(map[string]struct{})
		remediationList []string
		seenRemediations = make(map[string]struct{})
		refs            []collector.NormalizedReference
	)

	// Collect document-level references and pick best self SourceURL.
	sourceURL := selectCSAFSourceURL(doc.Document.References, opts.SourceURL)
	for _, r := range doc.Document.References {
		if u := strings.TrimSpace(r.URL); u != "" {
			refType := strings.TrimSpace(r.Category)
			if refType == "" {
				refType = "advisory"
			}
			refs = append(refs, collector.NormalizedReference{
				URL:     u,
				RefType: refType,
				Label:   strings.TrimSpace(r.Summary),
			})
		}
	}

	for _, vuln := range doc.Vulnerabilities {
		if cve := strings.ToUpper(strings.TrimSpace(vuln.CVE)); ingest.IsValidCVEID(cve) {
			cveSet[cve] = struct{}{}
		}
		if vuln.CWE != nil && strings.TrimSpace(vuln.CWE.ID) != "" {
			cweInputs = append(cweInputs, vuln.CWE.ID)
		}

		for _, sc := range vuln.Scores {
			if sc.CVSSV4 != nil {
				considerScore(sc.CVSSV4.BaseScore, sc.CVSSV4.VectorString, sc.CVSSV4.BaseSeverity, 40)
			}
			if sc.CVSSV3 != nil {
				pri := 30
				if strings.HasPrefix(strings.TrimSpace(sc.CVSSV3.Version), "3.1") ||
					strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sc.CVSSV3.VectorString)), "CVSS:3.1") {
					pri = 31
				}
				considerScore(sc.CVSSV3.BaseScore, sc.CVSSV3.VectorString, sc.CVSSV3.BaseSeverity, pri)
			}
			if sc.CVSSV2 != nil {
				considerScore(sc.CVSSV2.BaseScore, sc.CVSSV2.VectorString, "", 20)
			}
		}

		if vuln.ProductStatus != nil {
			for _, pid := range vuln.ProductStatus.KnownAffected {
				affectedIDs[strings.TrimSpace(pid)] = struct{}{}
			}
			for _, pid := range vuln.ProductStatus.FirstAffected {
				affectedIDs[strings.TrimSpace(pid)] = struct{}{}
			}
			for _, pid := range vuln.ProductStatus.LastAffected {
				affectedIDs[strings.TrimSpace(pid)] = struct{}{}
			}
			for _, pid := range vuln.ProductStatus.Fixed {
				fixedIDs[strings.TrimSpace(pid)] = struct{}{}
			}
			for _, pid := range vuln.ProductStatus.FirstFixed {
				fixedIDs[strings.TrimSpace(pid)] = struct{}{}
			}
		}

		for _, rem := range vuln.Remediations {
			details := strings.TrimSpace(rem.Details)
			if details != "" {
				cat := strings.TrimSpace(rem.Category)
				entry := details
				if cat != "" {
					entry = fmt.Sprintf("[%s] %s", cat, details)
				}
				if rem.RestartRequired != nil && strings.TrimSpace(rem.RestartRequired.Category) != "" {
					entry += fmt.Sprintf(" (restart required: %s)", strings.TrimSpace(rem.RestartRequired.Category))
				}
				if _, dup := seenRemediations[entry]; !dup {
					seenRemediations[entry] = struct{}{}
					remediationList = append(remediationList, entry)
				}
			}
			if u := strings.TrimSpace(rem.URL); u != "" {
				refType := "remediation"
				if strings.EqualFold(rem.Category, "vendor_fix") {
					refType = "patch"
				} else if strings.EqualFold(rem.Category, "workaround") || strings.EqualFold(rem.Category, "mitigation") {
					refType = "mitigation"
				}
				refs = append(refs, collector.NormalizedReference{
					URL:     u,
					RefType: refType,
					Label:   TruncateSummary(details, 120),
					Tags:    nonEmptySlice(strings.TrimSpace(rem.Category)),
				})
			}
		}

		for _, r := range vuln.References {
			if u := strings.TrimSpace(r.URL); u != "" {
				refType := strings.TrimSpace(r.Category)
				if refType == "" {
					refType = "external"
				}
				refs = append(refs, collector.NormalizedReference{
					URL:     u,
					RefType: refType,
					Label:   strings.TrimSpace(r.Summary),
				})
			}
		}
	}

	affectedPkgs := buildCSAFAffectedPackages(products, affectedIDs, fixedIDs, defaultVendor)

	cveIDs := make([]string, 0, len(cveSet))
	for cve := range cveSet {
		cveIDs = append(cveIDs, cve)
	}
	sort.Strings(cveIDs)

	cwes := ingest.NormalizeCWEIDs(cweInputs...)
	if len(cwes) == 0 {
		cwes = nil
	}

	if bestSeverity == "" {
		if bestScore != nil {
			bestSeverity = SeverityFromCVSS(*bestScore)
		} else {
			bestSeverity = string(domain.SeverityUnknown)
		}
	}

	tags := []string{"csaf"}
	if cat := NormalizeIdentifier(doc.Document.Category); cat != "" {
		tags = append(tags, cat)
	}
	tags = MergeTags(tags, opts.ExtraTags)

	rawCopy := make(json.RawMessage, len(trimmed))
	copy(rawCopy, trimmed)

	return collector.NormalizedAdvisory{
		ExternalID:       externalID,
		Region:           region,
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  contentMD,
		SourceURL:        sourceURL,
		Severity:         bestSeverity,
		CVSSScore:        bestScore,
		CVSSVector:       bestVector,
		Remediation:      strings.Join(remediationList, "\n\n"),
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		ExtractCVEs:      len(cveIDs) == 0,
		AffectedPackages: affectedPkgs,
		References:       DedupeReferences(refs),
		PublishedAt:      publishedAt,
		UpdatedAt:        updatedAt,
		RawPayload:       rawCopy,
	}, nil
}

func extractCSAFNotes(docNotes []csafNote, vulns []csafVulnerability) (summary string, contentMD string) {
	var sections []string
	var fallbackSummary string

	for _, n := range docNotes {
		text := strings.TrimSpace(n.Text)
		if text == "" {
			continue
		}
		cat := strings.ToLower(strings.TrimSpace(n.Category))
		if cat == "summary" && summary == "" {
			summary = text
		} else if (cat == "description" || cat == "general" || cat == "details") && fallbackSummary == "" {
			fallbackSummary = text
		}
		if cat == "legal_disclaimer" {
			continue
		}
		heading := strings.TrimSpace(n.Title)
		if heading == "" && cat != "" {
			heading = strings.ToUpper(cat[:1]) + cat[1:]
		}
		if heading != "" {
			sections = append(sections, fmt.Sprintf("## %s\n\n%s", heading, text))
		} else {
			sections = append(sections, text)
		}
	}

	// Append per-vulnerability notes when present and not already duplicated in document notes.
	for _, v := range vulns {
		var vParts []string
		for _, n := range v.Notes {
			txt := strings.TrimSpace(n.Text)
			if txt == "" || strings.EqualFold(n.Category, "legal_disclaimer") {
				continue
			}
			if fallbackSummary == "" {
				fallbackSummary = txt
			}
			vParts = append(vParts, txt)
		}
		if len(vParts) > 0 {
			header := strings.TrimSpace(v.CVE)
			if v.Title != "" && header != "" {
				header += " — " + strings.TrimSpace(v.Title)
			} else if header == "" {
				header = strings.TrimSpace(v.Title)
			}
			body := strings.Join(vParts, "\n\n")
			if header != "" {
				sections = append(sections, fmt.Sprintf("### %s\n\n%s", header, body))
			} else {
				sections = append(sections, body)
			}
		}
	}

	if summary == "" {
		summary = TruncateSummary(fallbackSummary, 500)
	}
	contentMD = strings.Join(sections, "\n\n")
	if contentMD == "" {
		contentMD = summary
	}
	return summary, contentMD
}

func selectCSAFSourceURL(refs []csafReference, fallback string) string {
	var selfFallback string
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(r.Category), "self") {
			if !strings.HasSuffix(strings.ToLower(u), ".json") {
				return u
			}
			if selfFallback == "" {
				selfFallback = u
			}
		}
	}
	if selfFallback != "" {
		return selfFallback
	}
	return strings.TrimSpace(fallback)
}

func resolveCSAFProductTree(tree *csafProductTree, defaultVendor string) map[string]resolvedCSAFProduct {
	products := make(map[string]resolvedCSAFProduct)
	if tree == nil {
		return products
	}

	for _, fpn := range tree.FullProductNames {
		p := buildResolvedProduct(fpn, branchContext{Vendor: defaultVendor})
		if p.ProductID != "" {
			products[p.ProductID] = p
		}
	}

	var walkBranches func(branches []csafBranch, ctx branchContext)
	walkBranches = func(branches []csafBranch, ctx branchContext) {
		for _, b := range branches {
			next := ctx
			cat := strings.ToLower(strings.TrimSpace(b.Category))
			name := strings.TrimSpace(b.Name)
			switch cat {
			case "vendor":
				if name != "" {
					next.Vendor = name
				}
			case "product_family":
				if name != "" {
					next.ProductFam = name
				}
			case "product_name":
				if name != "" {
					next.ProductName = name
				}
			case "product_version":
				if name != "" {
					next.Version = name
				}
			case "product_version_range":
				if name != "" {
					next.VersionRange = name
				}
			}

			if b.Product != nil {
				p := buildResolvedProduct(*b.Product, next)
				if p.ProductID != "" {
					products[p.ProductID] = p
				}
			}
			if len(b.Branches) > 0 {
				walkBranches(b.Branches, next)
			}
		}
	}
	walkBranches(tree.Branches, branchContext{Vendor: defaultVendor})

	for _, rel := range tree.Relationships {
		base := buildResolvedProduct(rel.FullProductName, branchContext{Vendor: defaultVendor})
		if ref, ok := products[strings.TrimSpace(rel.ProductReference)]; ok {
			// When the relationship's own full_product_name lacks an explicit CPE/PURL,
			// prefer the referenced component's structured vendor/product/version/identifiers.
			hasExplicitHelper := rel.FullProductName.ProductIdentificationHelper != nil &&
				(strings.TrimSpace(rel.FullProductName.ProductIdentificationHelper.CPE) != "" ||
					strings.TrimSpace(rel.FullProductName.ProductIdentificationHelper.PURL) != "")
			if !hasExplicitHelper {
				merged := ref
				merged.ProductID = base.ProductID
				if base.Name != "" {
					merged.Name = base.Name
				}
				base = merged
			} else {
				base = mergeResolvedProducts(base, ref)
			}
		}
		if relTo, ok := products[strings.TrimSpace(rel.RelatesToProductReference)]; ok {
			if base.Vendor == "" {
				base.Vendor = relTo.Vendor
			}
			if base.Product == "" {
				base.Product = relTo.Product
			}
			if base.CPE == "" {
				base.CPE = relTo.CPE
			}
			if base.PURL == "" {
				base.PURL = relTo.PURL
			}
		}
		if base.ProductID != "" {
			products[base.ProductID] = base
		}
	}

	return products
}

func buildResolvedProduct(fpn csafFullProductName, ctx branchContext) resolvedCSAFProduct {
	p := resolvedCSAFProduct{
		ProductID:    strings.TrimSpace(fpn.ProductID),
		Name:         strings.TrimSpace(fpn.Name),
		Vendor:       NormalizeIdentifier(ctx.Vendor),
		Product:      NormalizeIdentifier(ctx.ProductName),
		Version:      strings.TrimSpace(ctx.Version),
		VersionRange: strings.TrimSpace(ctx.VersionRange),
	}
	if p.Product == "" && ctx.ProductFam != "" {
		p.Product = NormalizeIdentifier(ctx.ProductFam)
	}

	if fpn.ProductIdentificationHelper != nil {
		p.CPE = strings.TrimSpace(fpn.ProductIdentificationHelper.CPE)
		p.PURL = strings.TrimSpace(fpn.ProductIdentificationHelper.PURL)
	}

	if p.CPE != "" {
		cpeVendor, cpeProd, cpeVer := ParseCPE(p.CPE)
		if cpeVendor != "" {
			p.Vendor = cpeVendor
		}
		if cpeProd != "" {
			p.Product = cpeProd
		}
		if p.Version == "" && cpeVer != "" {
			p.Version = cpeVer
		}
	}

	if p.PURL != "" {
		eco, purlVendor, purlProd, purlVer := ParsePURL(p.PURL)
		if eco != "" {
			p.Ecosystem = eco
		}
		if purlVendor != "" && p.CPE == "" {
			p.Vendor = purlVendor
		} else if p.Vendor == "" && purlVendor != "" {
			p.Vendor = purlVendor
		}
		if purlProd != "" && p.CPE == "" {
			p.Product = purlProd
		} else if p.Product == "" && purlProd != "" {
			p.Product = purlProd
		}
		if p.Version == "" && purlVer != "" {
			p.Version = purlVer
		}
	}

	if p.Product == "" && p.Name != "" {
		p.Product = NormalizeIdentifier(p.Name)
	}
	return p
}

func mergeResolvedProducts(dst, src resolvedCSAFProduct) resolvedCSAFProduct {
	if dst.Vendor == "" {
		dst.Vendor = src.Vendor
	}
	if dst.Product == "" {
		dst.Product = src.Product
	}
	if dst.Version == "" {
		dst.Version = src.Version
	}
	if dst.VersionRange == "" {
		dst.VersionRange = src.VersionRange
	}
	if dst.CPE == "" {
		dst.CPE = src.CPE
	}
	if dst.PURL == "" {
		dst.PURL = src.PURL
	}
	if dst.Ecosystem == "" {
		dst.Ecosystem = src.Ecosystem
	}
	return dst
}

func buildCSAFAffectedPackages(
	products map[string]resolvedCSAFProduct,
	affectedIDs map[string]struct{},
	fixedIDs map[string]struct{},
	defaultVendor string,
) []collector.NormalizedAffectedPackage {
	// Index fixed versions by (vendor, product) so affected entries can link their fixed version.
	fixedByProduct := make(map[string][]string)
	fixedProducts := make([]resolvedCSAFProduct, 0, len(fixedIDs))
	for pid := range fixedIDs {
		p, ok := products[pid]
		if !ok {
			continue
		}
		fixedProducts = append(fixedProducts, p)
		ver := p.Version
		if ver == "" {
			ver = extractVersionFromRange(p.VersionRange)
		}
		if ver != "" {
			key := p.Vendor + "|" + p.Product
			fixedByProduct[key] = append(fixedByProduct[key], ver)
		}
	}
	for k, vers := range fixedByProduct {
		sort.Strings(vers)
		fixedByProduct[k] = vers
	}

	var pkgs []collector.NormalizedAffectedPackage
	seenAffectedProdKeys := make(map[string]struct{})

	for pid := range affectedIDs {
		p, ok := products[pid]
		if !ok {
			if pid == "" {
				continue
			}
			p = resolvedCSAFProduct{
				ProductID: pid,
				Vendor:    NormalizeIdentifier(defaultVendor),
				Product:   NormalizeIdentifier(pid),
			}
		}

		prodKey := p.Vendor + "|" + p.Product
		seenAffectedProdKeys[prodKey] = struct{}{}

		pkg := resolvedProductToAffectedPackage(p)
		if pkg.FixedVersion == "" {
			if fixedList := fixedByProduct[prodKey]; len(fixedList) > 0 {
				pkg.FixedVersion = fixedList[0]
			}
		}
		pkgs = append(pkgs, pkg)
	}

	// If a fixed product has no corresponding affected entry, still emit an entry carrying FixedVersion.
	for _, fp := range fixedProducts {
		prodKey := fp.Vendor + "|" + fp.Product
		if _, covered := seenAffectedProdKeys[prodKey]; covered {
			continue
		}
		ver := fp.Version
		if ver == "" {
			ver = extractVersionFromRange(fp.VersionRange)
		}
		if ver == "" {
			continue
		}
		pkgs = append(pkgs, collector.NormalizedAffectedPackage{
			VendorNorm:          fp.Vendor,
			ProductNorm:         fp.Product,
			CPE:                 fp.CPE,
			PURL:                fp.PURL,
			Ecosystem:           fp.Ecosystem,
			VersionScheme:       inferVersionScheme(ver),
			VersionEnd:          ver,
			VersionEndInclusive: false,
			FixedVersion:        ver,
		})
	}

	return DedupeAffectedPackages(pkgs)
}

func resolvedProductToAffectedPackage(p resolvedCSAFProduct) collector.NormalizedAffectedPackage {
	pkg := collector.NormalizedAffectedPackage{
		VendorNorm:  p.Vendor,
		ProductNorm: p.Product,
		CPE:         p.CPE,
		PURL:        p.PURL,
		Ecosystem:   p.Ecosystem,
	}

	if p.VersionRange != "" {
		start, startInc, end, endInc, fixed := parseCSAFVersionRange(p.VersionRange)
		pkg.VersionStart = start
		pkg.VersionStartInclusive = startInc
		pkg.VersionEnd = end
		pkg.VersionEndInclusive = endInc
		pkg.FixedVersion = fixed
		sampleVer := start
		if sampleVer == "" {
			sampleVer = end
		}
		pkg.VersionScheme = inferVersionScheme(sampleVer)
		return pkg
	}

	if p.Version != "" {
		pkg.VersionStart = p.Version
		pkg.VersionStartInclusive = true
		pkg.VersionEnd = p.Version
		pkg.VersionEndInclusive = true
		pkg.VersionScheme = inferVersionScheme(p.Version)
		return pkg
	}

	pkg.VersionScheme = domain.VersionSchemeUnknown
	return pkg
}

var (
	semverPattern  = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)
	versOpPattern  = regexp.MustCompile(`^(<=|>=|<|>|=)\s*(.+)$`)
	rangeDashRegex = regexp.MustCompile(`(?i)^\s*([0-9][0-9A-Za-z._-]*)\s*(?:-|to|through)\s*([0-9][0-9A-Za-z._-]*)\s*$`)
)

func inferVersionScheme(ver string) domain.VersionScheme {
	v := strings.TrimSpace(ver)
	if v == "" {
		return domain.VersionSchemeUnknown
	}
	if semverPattern.MatchString(v) {
		return domain.VersionSchemeSemver
	}
	return domain.VersionSchemeVendor
}

func parseCSAFVersionRange(raw string) (start string, startInc bool, end string, endInc bool, fixed string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, "", false, ""
	}

	// Support Package URL vers: syntax (e.g., "vers:generic/>=16.12.1|<17.9.4").
	if strings.HasPrefix(strings.ToLower(s), "vers:") {
		if idx := strings.Index(s, "/"); idx >= 0 {
			s = s[idx+1:]
		}
	}

	if m := rangeDashRegex.FindStringSubmatch(s); len(m) == 3 {
		return m[1], true, m[2], true, ""
	}

	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return r == '|' || r == ',' || r == ';'
	})
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if m := versOpPattern.FindStringSubmatch(tok); len(m) == 3 {
			op := m[1]
			val := strings.TrimSpace(m[2])
			switch op {
			case ">=":
				start = val
				startInc = true
			case ">":
				start = val
				startInc = false
			case "<=":
				end = val
				endInc = true
			case "<":
				end = val
				endInc = false
				fixed = val
			case "=":
				start = val
				startInc = true
				end = val
				endInc = true
			}
		}
	}
	return start, startInc, end, endInc, fixed
}

func extractVersionFromRange(raw string) string {
	start, _, end, _, fixed := parseCSAFVersionRange(raw)
	if fixed != "" {
		return fixed
	}
	if start != "" {
		return start
	}
	return end
}

func extractVendorFromPublisher(publisherName string) string {
	s := strings.TrimSpace(publisherName)
	if s == "" {
		return ""
	}
	// Strip common suffixes like "PSIRT", "Inc.", "Systems", "Networks", "Security".
	lower := strings.ToLower(s)
	for _, known := range []string{"cisco", "palo alto", "fortinet", "f5", "juniper", "redhat", "red hat", "microsoft", "siemens", "cisa"} {
		if strings.Contains(lower, known) {
			return NormalizeIdentifier(known)
		}
	}
	fields := strings.Fields(s)
	if len(fields) > 0 {
		return NormalizeIdentifier(fields[0])
	}
	return ""
}

func nonEmptySlice(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
