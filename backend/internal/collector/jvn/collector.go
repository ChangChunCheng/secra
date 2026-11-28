package jvn

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
)

const (
	// Slug is the canonical Source slug for JVN / JVNDB.
	Slug = "jvn"
	// DefaultBaseURL is the public zero-key MyJVN API endpoint.
	DefaultBaseURL = "https://jvndb.jvn.jp/myjvn"
	// DefaultFeed specifies the standard MyJVN RDF/XML vulnerability overview feed.
	DefaultFeed = "hnd"
	// DefaultMaxCountItem is the maximum items MyJVN returns per page (API limit is 50).
	DefaultMaxCountItem = 50
	// DefaultMaxPages caps pagination per Fetch invocation.
	DefaultMaxPages = 200
	// CursorKeyLastModifiedAt stores the RFC3339 UTC watermark of the most recently modified JVNDB item.
	CursorKeyLastModifiedAt = "last_modified_at"
)

// DefaultRateLimit is a polite per-host rate limit for jvndb.jvn.jp.
var DefaultRateLimit = collector.HostRateLimit{
	Requests: 1,
	Window:   time.Second,
}

// Config configures the JVN / JVNDB Collector. All fields are optional for zero-key operation.
type Config struct {
	BaseURL      string
	Feed         string // Defaults to "hnd"
	MaxCountItem int    // Defaults to 50
	MaxPages     int
	HTTPClient   *collector.RateLimitedHTTPClient
	Logger       *slog.Logger
}

// Collector fetches Japanese vulnerability advisories from the MyJVN API / JVNDB RDF XML feed.
type Collector struct {
	baseURL      string
	feed         string
	maxCountItem int
	maxPages     int
	httpClient   *collector.RateLimitedHTTPClient
	logger       *slog.Logger
}

var _ collector.Collector = (*Collector)(nil)

// New constructs a JVN / JVNDB Collector ready for zero-key operation.
func New(cfg Config) *Collector {
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	feed := strings.TrimSpace(cfg.Feed)
	if feed == "" {
		feed = DefaultFeed
	}

	maxCount := cfg.MaxCountItem
	if maxCount <= 0 {
		maxCount = DefaultMaxCountItem
	}

	maxPages := cfg.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		limit := DefaultRateLimit
		hostLimits := map[string]collector.HostRateLimit{}
		if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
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
		baseURL:      baseURL,
		feed:         feed,
		maxCountItem: maxCount,
		maxPages:     maxPages,
		httpClient:   httpClient,
		logger:       logger,
	}
}

// Slug returns the canonical Source slug ("jvn").
func (c *Collector) Slug() string {
	return Slug
}

// Metadata returns static Source capabilities and defaults for JVN / JVNDB.
func (c *Collector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            Slug,
		Name:            "JVN / JVNDB",
		Category:        "cert",
		Region:          "JP",
		Protocol:        "jvn_api",
		DefaultCron:     "0 */30 * * * *",
		DefaultPriority: 30,
		Description:     "Japan Vulnerability Notes (JVN / JVNDB) MyJVN API RDF/XML feed",
	}
}

// Fetch retrieves JVNDB advisories from the MyJVN RDF/XML feed with pagination and incremental cursoring.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	baseURL := resolveConfigString(req.Config, "base_url", c.baseURL)
	feed := resolveConfigString(req.Config, "feed", c.feed)
	maxCount := resolveConfigInt(req.Config, "max_count_item", c.maxCountItem)
	if maxCount <= 0 {
		maxCount = DefaultMaxCountItem
	}

	cursorTime := parseCursorTime(req.Cursor, CursorKeyLastModifiedAt)
	var fromTime time.Time
	switch {
	case !req.Since.IsZero():
		fromTime = req.Since.UTC()
	case !cursorTime.IsZero():
		fromTime = cursorTime
	}

	var untilTime time.Time
	if !req.Until.IsZero() {
		untilTime = req.Until.UTC()
	}

	var (
		advisories    []collector.NormalizedAdvisory
		seenIDs       = make(map[string]struct{})
		maxModifiedAt = cursorTime
		startItem     = 1
	)

	for page := 0; page < c.maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		reqURL, err := buildMyJVNURL(baseURL, feed, startItem, maxCount, fromTime, untilTime)
		if err != nil {
			return nil, nil, fmt.Errorf("jvn build request URL: %w", err)
		}

		body, _, _, err := c.httpClient.GetBytes(ctx, reqURL, map[string]string{
			"Accept": "application/rdf+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
		})
		if err != nil {
			return nil, nil, fmt.Errorf("jvn fetch startItem=%d (%s): %w", startItem, reqURL, err)
		}

		doc, err := parseRDF(body)
		if err != nil {
			return nil, nil, fmt.Errorf("jvn parse RDF startItem=%d: %w", startItem, err)
		}

		if doc.Status != nil && doc.Status.RetCd != "" && doc.Status.RetCd != "0" {
			return nil, nil, fmt.Errorf("myjvn api error retCd=%s errCd=%s: %s",
				doc.Status.RetCd, doc.Status.ErrCd, strings.TrimSpace(doc.Status.ErrMsg))
		}

		if len(doc.Items) == 0 {
			break
		}

		for _, item := range doc.Items {
			adv, ok := normalizeItem(item)
			if !ok {
				continue
			}

			recordTime := adv.UpdatedAt
			if recordTime.IsZero() {
				recordTime = adv.PublishedAt
			}

			// Incremental cursor filtering when running non-backfill polls without explicit Since.
			if !req.IsBackfill && req.Since.IsZero() && !cursorTime.IsZero() && !recordTime.IsZero() {
				if !recordTime.After(cursorTime) {
					continue
				}
			}
			if !req.Since.IsZero() && !recordTime.IsZero() && recordTime.Before(req.Since.UTC()) {
				continue
			}
			if !untilTime.IsZero() && !recordTime.IsZero() && recordTime.After(untilTime) {
				continue
			}

			if _, dup := seenIDs[adv.ExternalID]; dup {
				continue
			}
			seenIDs[adv.ExternalID] = struct{}{}
			advisories = append(advisories, adv)

			if recordTime.After(maxModifiedAt) {
				maxModifiedAt = recordTime
			}
		}

		// Determine if another page is available via MyJVN Status metadata.
		if doc.Status == nil || doc.Status.TotalRes <= 0 {
			break
		}
		returned := doc.Status.TotalResRet
		if returned <= 0 {
			returned = len(doc.Items)
		}
		nextStart := startItem + returned
		if nextStart > doc.Status.TotalRes || returned == 0 {
			break
		}
		startItem = nextStart
	}

	nextCursor := cloneCursor(req.Cursor)
	if !maxModifiedAt.IsZero() {
		nextCursor[CursorKeyLastModifiedAt] = maxModifiedAt.UTC().Format(time.RFC3339)
	}

	return advisories, nextCursor, nil
}

func buildMyJVNURL(baseURL, feed string, startItem, maxCount int, fromTime, untilTime time.Time) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}

	q := u.Query()
	if q.Get("method") == "" {
		q.Set("method", "getVulnOverviewList")
	}
	if q.Get("feed") == "" {
		q.Set("feed", feed)
	}
	if startItem > 1 {
		q.Set("startItem", strconv.Itoa(startItem))
	}
	if maxCount > 0 {
		q.Set("maxCountItem", strconv.Itoa(maxCount))
	}

	if !fromTime.IsZero() || !untilTime.IsZero() {
		// Disable preset ranges so MyJVN honors explicit modification date bounds.
		q.Set("rangeDatePublished", "n")
		q.Set("rangeDateFirstPublished", "n")
		if !fromTime.IsZero() {
			jst := fromTime.In(jstLocation())
			q.Set("dateModStartY", strconv.Itoa(jst.Year()))
			q.Set("dateModStartM", fmt.Sprintf("%02d", int(jst.Month())))
			q.Set("dateModStartD", fmt.Sprintf("%02d", jst.Day()))
		}
		if !untilTime.IsZero() {
			jst := untilTime.In(jstLocation())
			q.Set("dateModEndY", strconv.Itoa(jst.Year()))
			q.Set("dateModEndM", fmt.Sprintf("%02d", int(jst.Month())))
			q.Set("dateModEndD", fmt.Sprintf("%02d", jst.Day()))
		}
	} else {
		if q.Get("rangeDatePublished") == "" {
			q.Set("rangeDatePublished", "m")
		}
		if q.Get("rangeDateFirstPublished") == "" {
			q.Set("rangeDateFirstPublished", "n")
		}
	}

	u.RawQuery = q.Encode()
	return u.String(), nil
}

func jstLocation() *time.Location {
	return time.FixedZone("JST", 9*60*60)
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
	t, _ := parseJVNTime(s)
	return t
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

func resolveConfigInt(cfg map[string]any, key string, fallback int) int {
	if len(cfg) == 0 {
		return fallback
	}
	raw, ok := cfg[key]
	if !ok || raw == nil {
		return fallback
	}
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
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
