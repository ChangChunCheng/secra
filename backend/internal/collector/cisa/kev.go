package cisa

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// KEVSlug is the canonical Source slug for the CISA Known Exploited Vulnerabilities catalog.
	KEVSlug = "cisa-kev"
	// DefaultKEVFeedURL is the zero-key public CISA KEV JSON catalog endpoint.
	DefaultKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// DefaultKEVCatalogPageURL is the human-readable CISA KEV catalog page.
	DefaultKEVCatalogPageURL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

	// KEVCursorCatalogVersion stores the last processed catalogVersion in sources.cursor_state.
	KEVCursorCatalogVersion = "catalog_version"
	// KEVCursorDateReleased stores the last processed dateReleased in sources.cursor_state.
	KEVCursorDateReleased = "date_released"
	// KEVCursorCount stores the catalog entry count from the last successful fetch.
	KEVCursorCount = "count"
)

// Compile-time check that KEVCollector implements collector.Collector.
var _ collector.Collector = (*KEVCollector)(nil)

// KEVConfig configures the CISA KEV Collector.
type KEVConfig struct {
	FeedURL string
}

// KEVCollector fetches the CISA Known Exploited Vulnerabilities JSON catalog and emits
// NormalizedAdvisories carrying structured KEV Exploitation Signals.
type KEVCollector struct {
	httpClient *collector.RateLimitedHTTPClient
	feedURL    string
}

// NewKEV constructs a zero-key CISA KEV Collector.
func NewKEV(httpClient *collector.RateLimitedHTTPClient, cfg KEVConfig) *KEVCollector {
	if httpClient == nil {
		httpClient = collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{})
	}
	feedURL := strings.TrimSpace(cfg.FeedURL)
	if feedURL == "" {
		feedURL = DefaultKEVFeedURL
	}
	return &KEVCollector{
		httpClient: httpClient,
		feedURL:    feedURL,
	}
}

// RegisterAll registers both CISA KEV and CISA Advisories Collectors in registry.
func RegisterAll(
	registry *collector.Registry,
	httpClient *collector.RateLimitedHTTPClient,
	kevCfg KEVConfig,
	advCfg AdvisoriesConfig,
) error {
	if err := registry.Register(NewKEV(httpClient, kevCfg)); err != nil {
		return err
	}
	return registry.Register(NewAdvisories(httpClient, advCfg))
}

// Slug returns the canonical Source slug ("cisa-kev").
func (c *KEVCollector) Slug() string {
	return KEVSlug
}

// Metadata returns static capabilities and defaults matching SECRA's Source catalog.
func (c *KEVCollector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            KEVSlug,
		Name:            "CISA KEV Catalog",
		Category:        "kev",
		Region:          "US",
		Protocol:        "cisa_kev",
		DefaultCron:     "0 */30 * * * *",
		DefaultPriority: 30,
		Description:     "CISA Known Exploited Vulnerabilities (KEV) public JSON catalog providing authoritative Exploitation Signals.",
	}
}

type kevCatalog struct {
	Title           string            `json:"title"`
	CatalogVersion  string            `json:"catalogVersion"`
	DateReleased    string            `json:"dateReleased"`
	Count           int               `json:"count"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	Notes                      string   `json:"notes"`
	CWEs                       []string `json:"cwes"`
}

// Fetch retrieves the CISA KEV JSON catalog.
//   - On incremental runs where catalogVersion and dateReleased match the stored cursor (and no
//     explicit backfill/date range is requested), it returns an empty slice without re-emitting
//     unchanged entries.
//   - On initial runs and backfills (req.IsBackfill == true with zero Since/Until), it emits the
//     full KEV catalog.
//   - When explicit Since/Until bounds are provided, entries are filtered by dateAdded.
func (c *KEVCollector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	feedURL := getConfigString(req.Config, "feed_url", "feedURL", "base_url", "url")
	if feedURL == "" {
		feedURL = c.feedURL
	}

	var catalog kevCatalog
	if _, err := c.httpClient.GetJSON(ctx, feedURL, nil, &catalog); err != nil {
		return nil, nil, fmt.Errorf("fetch CISA KEV catalog from %s: %w", feedURL, err)
	}

	nextCursor := cloneCursor(req.Cursor)
	catalogVersion := strings.TrimSpace(catalog.CatalogVersion)
	dateReleased := strings.TrimSpace(catalog.DateReleased)

	prevVersion, _ := req.Cursor[KEVCursorCatalogVersion].(string)
	prevReleased, _ := req.Cursor[KEVCursorDateReleased].(string)

	hasDateFilter := !req.Since.IsZero() || !req.Until.IsZero()
	if !req.IsBackfill && !hasDateFilter &&
		catalogVersion != "" && dateReleased != "" &&
		strings.TrimSpace(prevVersion) == catalogVersion &&
		strings.TrimSpace(prevReleased) == dateReleased {
		return []collector.NormalizedAdvisory{}, nextCursor, nil
	}

	releasedAt := parseFlexibleTimestamp(dateReleased)
	advisories := make([]collector.NormalizedAdvisory, 0, len(catalog.Vulnerabilities))

	for _, rawEntry := range catalog.Vulnerabilities {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		adv, dateAdded, ok, err := normalizeKEVEntry(rawEntry, releasedAt)
		if err != nil {
			return nil, nil, fmt.Errorf("parse CISA KEV entry: %w", err)
		}
		if !ok {
			continue
		}

		if hasDateFilter && !dateAdded.IsZero() {
			if !req.Since.IsZero() && dateAdded.Before(req.Since.UTC()) {
				continue
			}
			if !req.Until.IsZero() && dateAdded.After(req.Until.UTC()) {
				continue
			}
		}

		advisories = append(advisories, adv)
	}

	if catalogVersion != "" {
		nextCursor[KEVCursorCatalogVersion] = catalogVersion
	}
	if dateReleased != "" {
		nextCursor[KEVCursorDateReleased] = dateReleased
	}
	if catalog.Count > 0 {
		nextCursor[KEVCursorCount] = catalog.Count
	} else {
		nextCursor[KEVCursorCount] = len(catalog.Vulnerabilities)
	}

	return advisories, nextCursor, nil
}

func normalizeKEVEntry(raw json.RawMessage, catalogReleasedAt time.Time) (collector.NormalizedAdvisory, time.Time, bool, error) {
	var entry kevEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return collector.NormalizedAdvisory{}, time.Time{}, false, err
	}

	cveID := strings.ToUpper(strings.TrimSpace(entry.CVEID))
	if cveID == "" {
		return collector.NormalizedAdvisory{}, time.Time{}, false, nil
	}

	dateAdded := parseFlexibleTimestamp(entry.DateAdded)
	dueDate := parseFlexibleTimestamp(entry.DueDate)

	var dateAddedPtr, dueDatePtr *time.Time
	if !dateAdded.IsZero() {
		t := dateAdded
		dateAddedPtr = &t
	}
	if !dueDate.IsZero() {
		t := dueDate
		dueDatePtr = &t
	}

	ransomwareUse := strings.EqualFold(strings.TrimSpace(entry.KnownRansomwareCampaignUse), "Known")
	requiredAction := strings.TrimSpace(entry.RequiredAction)
	notes := strings.TrimSpace(entry.Notes)

	title := strings.TrimSpace(entry.VulnerabilityName)
	if title == "" {
		title = strings.TrimSpace(fmt.Sprintf("%s: %s %s", cveID, strings.TrimSpace(entry.VendorProject), strings.TrimSpace(entry.Product)))
	}
	summary := strings.TrimSpace(entry.ShortDescription)

	cwes := ingest.NormalizeCWEIDs(entry.CWEs...)

	var affected []collector.NormalizedAffectedPackage
	vendorNorm := normalizeIdentifier(entry.VendorProject)
	productNorm := normalizeIdentifier(entry.Product)
	if vendorNorm != "" || productNorm != "" {
		affected = []collector.NormalizedAffectedPackage{
			{
				VendorNorm:    vendorNorm,
				ProductNorm:   productNorm,
				VersionScheme: domain.VersionSchemeUnknown,
			},
		}
	}

	noteURLs := extractRawURLs(notes)
	refs := make([]collector.NormalizedReference, 0, len(noteURLs))
	for _, u := range noteURLs {
		refs = append(refs, collector.NormalizedReference{
			URL:     u,
			RefType: inferKEVRefType(u),
			Tags:    []string{"cisa-kev"},
		})
	}

	tags := []string{"cisa-kev", "known-exploited"}
	if ransomwareUse {
		tags = append(tags, "ransomware")
	}

	updatedAt := catalogReleasedAt
	if updatedAt.IsZero() {
		updatedAt = dateAdded
	}

	rawCopy := make(json.RawMessage, len(raw))
	copy(rawCopy, raw)

	adv := collector.NormalizedAdvisory{
		ExternalID:       "CISA-KEV-" + cveID,
		Region:           "US",
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  buildKEVMarkdown(cveID, entry, ransomwareUse, cwes, noteURLs),
		SourceURL:        DefaultKEVCatalogPageURL,
		Severity:         string(domain.SeverityUnknown),
		Remediation:      requiredAction,
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           []string{cveID},
		ExtractCVEs:      false,
		AffectedPackages: affected,
		References:       refs,
		KEVSignal: &collector.KEVMetadata{
			DateAdded:      dateAddedPtr,
			DueDate:        dueDatePtr,
			RansomwareUse:  ransomwareUse,
			RequiredAction: requiredAction,
			Notes:          notes,
		},
		PublishedAt: dateAdded,
		UpdatedAt:   updatedAt,
		RawPayload:  rawCopy,
	}

	return adv, dateAdded, true, nil
}

func inferKEVRefType(u string) string {
	lower := strings.ToLower(u)
	switch {
	case strings.Contains(lower, "nvd.nist.gov"):
		return "nvd"
	case strings.Contains(lower, "cisa.gov"):
		return "advisory"
	default:
		return "reference"
	}
}

func buildKEVMarkdown(cveID string, entry kevEntry, ransomwareUse bool, cwes, noteURLs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CISA KEV: %s\n\n", cveID)

	if name := strings.TrimSpace(entry.VulnerabilityName); name != "" {
		fmt.Fprintf(&b, "**%s**\n\n", name)
	}

	if desc := strings.TrimSpace(entry.ShortDescription); desc != "" {
		b.WriteString("## Description\n\n")
		b.WriteString(desc)
		b.WriteString("\n\n")
	}

	b.WriteString("## Exploitation Details\n\n")
	if v := strings.TrimSpace(entry.VendorProject); v != "" {
		fmt.Fprintf(&b, "- **Vendor / Project**: %s\n", v)
	}
	if p := strings.TrimSpace(entry.Product); p != "" {
		fmt.Fprintf(&b, "- **Product**: %s\n", p)
	}
	if d := strings.TrimSpace(entry.DateAdded); d != "" {
		fmt.Fprintf(&b, "- **Date Added to KEV**: %s\n", d)
	}
	if due := strings.TrimSpace(entry.DueDate); due != "" {
		fmt.Fprintf(&b, "- **Remediation Due Date**: %s\n", due)
	}
	if ransomwareUse {
		b.WriteString("- **Known Ransomware Campaign Use**: Known\n")
	} else {
		status := strings.TrimSpace(entry.KnownRansomwareCampaignUse)
		if status == "" {
			status = "Unknown"
		}
		fmt.Fprintf(&b, "- **Known Ransomware Campaign Use**: %s\n", status)
	}
	if len(cwes) > 0 {
		fmt.Fprintf(&b, "- **Weaknesses**: %s\n", strings.Join(cwes, ", "))
	}

	if action := strings.TrimSpace(entry.RequiredAction); action != "" {
		b.WriteString("\n## Required Action\n\n")
		b.WriteString(action)
		b.WriteString("\n")
	}

	if len(noteURLs) > 0 {
		b.WriteString("\n## References\n\n")
		for _, u := range noteURLs {
			fmt.Fprintf(&b, "- %s\n", u)
		}
	} else if notes := strings.TrimSpace(entry.Notes); notes != "" {
		b.WriteString("\n## Notes\n\n")
		b.WriteString(notes)
		b.WriteString("\n")
	}

	return strings.TrimSpace(b.String())
}
