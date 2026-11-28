package euvd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
)

const (
	// Slug is the canonical Source slug for ENISA EUVD.
	Slug = "enisa-euvd"
	// DefaultBaseURL is the public zero-key ENISA EUVD REST API base URL.
	DefaultBaseURL = "https://euvdservices.enisa.europa.eu"
	// DefaultWebBaseURL is the public ENISA EUVD portal base URL used for advisory links.
	DefaultWebBaseURL = "https://euvd.enisa.europa.eu"
	// DefaultEndpoint is the default paginated EUVD API path.
	DefaultEndpoint = "/api/search"
	// DefaultPageSize is the number of EUVD records requested per page.
	DefaultPageSize = 100
	// DefaultMaxPages caps pagination per Fetch invocation as a safety guard.
	DefaultMaxPages = 500
	// CursorKeyLastUpdatedAt stores the RFC3339 UTC watermark of the most recently updated EUVD record.
	CursorKeyLastUpdatedAt = "last_updated_at"
)

// DefaultRateLimit is the polite per-host rate limit applied when no custom HTTP client is supplied.
var DefaultRateLimit = collector.HostRateLimit{
	Requests: 2,
	Window:   time.Second,
}

// Config configures the ENISA EUVD Collector. All fields are optional for zero-key operation.
type Config struct {
	BaseURL    string
	WebBaseURL string
	Endpoint   string // Defaults to "/api/search"; also supports "/api/lastvulnerabilities"
	PageSize   int
	MaxPages   int
	HTTPClient *collector.RateLimitedHTTPClient
	Logger     *slog.Logger
}

// Collector fetches vulnerability advisories from the ENISA European Union Vulnerability Database (EUVD).
type Collector struct {
	baseURL    string
	webBaseURL string
	endpoint   string
	pageSize   int
	maxPages   int
	httpClient *collector.RateLimitedHTTPClient
	logger     *slog.Logger
}

var _ collector.Collector = (*Collector)(nil)

// New constructs an ENISA EUVD Collector ready for zero-key operation.
func New(cfg Config) *Collector {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	webBaseURL := strings.TrimRight(strings.TrimSpace(cfg.WebBaseURL), "/")
	if webBaseURL == "" {
		webBaseURL = DefaultWebBaseURL
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}

	pageSize := cfg.PageSize
	if pageSize <= 0 {
		pageSize = DefaultPageSize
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
		baseURL:    baseURL,
		webBaseURL: webBaseURL,
		endpoint:   endpoint,
		pageSize:   pageSize,
		maxPages:   maxPages,
		httpClient: httpClient,
		logger:     logger,
	}
}

// Slug returns the canonical Source slug ("enisa-euvd").
func (c *Collector) Slug() string {
	return Slug
}

// Metadata returns static Source capabilities and defaults for ENISA EUVD.
func (c *Collector) Metadata() collector.SourceMetadata {
	return collector.SourceMetadata{
		Slug:            Slug,
		Name:            "ENISA EUVD",
		Category:        "cert",
		Region:          "EU",
		Protocol:        "euvd_api",
		DefaultCron:     "0 */30 * * * *",
		DefaultPriority: 30,
		Description:     "European Union Vulnerability Database (ENISA EUVD) public REST API",
	}
}

// Fetch retrieves EUVD advisories incrementally or across a bounded [Since, Until] range.
func (c *Collector) Fetch(ctx context.Context, req collector.FetchRequest) ([]collector.NormalizedAdvisory, map[string]any, error) {
	baseURL := resolveConfigString(req.Config, "base_url", c.baseURL)
	baseURL = strings.TrimRight(baseURL, "/")
	webBaseURL := resolveConfigString(req.Config, "web_base_url", c.webBaseURL)
	webBaseURL = strings.TrimRight(webBaseURL, "/")
	endpoint := resolveConfigString(req.Config, "endpoint", c.endpoint)
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	pageSize := resolveConfigInt(req.Config, "page_size", c.pageSize)
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}

	cursorTime := parseCursorTime(req.Cursor, CursorKeyLastUpdatedAt)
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
		advisories   []collector.NormalizedAdvisory
		seenIDs      = make(map[string]struct{})
		maxUpdatedAt = cursorTime
		totalFetched = 0
	)

	isLastVulns := strings.EqualFold(strings.TrimRight(endpoint, "/"), "/api/lastvulnerabilities")

	for page := 0; page < c.maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		reqURL, err := buildRequestURL(baseURL, endpoint, page, pageSize, fromTime, untilTime, isLastVulns)
		if err != nil {
			return nil, nil, fmt.Errorf("euvd build request URL: %w", err)
		}

		body, _, _, err := c.httpClient.GetBytes(ctx, reqURL, map[string]string{
			"Accept": "application/json",
		})
		if err != nil {
			return nil, nil, fmt.Errorf("euvd fetch page %d (%s): %w", page, reqURL, err)
		}

		rawItems, total, isArrayResponse, err := decodePage(body)
		if err != nil {
			return nil, nil, fmt.Errorf("euvd decode page %d (%s): %w", page, reqURL, err)
		}

		if len(rawItems) == 0 {
			break
		}

		for _, rawItem := range rawItems {
			adv, ok, normErr := normalizeRecord(rawItem, webBaseURL)
			if normErr != nil {
				c.logger.Warn("skipping malformed EUVD record", "error", normErr)
				continue
			}
			if !ok {
				continue
			}

			recordTime := adv.UpdatedAt
			if recordTime.IsZero() {
				recordTime = adv.PublishedAt
			}

			// Enforce incremental cursor watermark when running normal polls (non-backfill, no explicit Since).
			if !req.IsBackfill && req.Since.IsZero() && !cursorTime.IsZero() && !recordTime.IsZero() {
				if !recordTime.After(cursorTime) {
					continue
				}
			}
			// Enforce explicit Since/Until bounds if provided.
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

			if recordTime.After(maxUpdatedAt) {
				maxUpdatedAt = recordTime
			}
		}

		totalFetched += len(rawItems)
		if isArrayResponse || isLastVulns {
			break
		}
		if total > 0 && totalFetched >= total {
			break
		}
		if len(rawItems) < pageSize {
			break
		}
	}

	nextCursor := cloneCursor(req.Cursor)
	if !maxUpdatedAt.IsZero() {
		nextCursor[CursorKeyLastUpdatedAt] = maxUpdatedAt.UTC().Format(time.RFC3339)
	}

	return advisories, nextCursor, nil
}

func buildRequestURL(baseURL, endpoint string, page, size int, fromTime, untilTime time.Time, isLastVulns bool) (string, error) {
	u, err := url.Parse(baseURL + endpoint)
	if err != nil {
		return "", err
	}

	if isLastVulns {
		return u.String(), nil
	}

	q := u.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	if !fromTime.IsZero() {
		q.Set("fromUpdatedDate", fromTime.UTC().Format("2006-01-02"))
	}
	if !untilTime.IsZero() {
		q.Set("toUpdatedDate", untilTime.UTC().Format("2006-01-02"))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func decodePage(body []byte) ([]json.RawMessage, int, bool, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, 0, false, nil
	}

	if strings.HasPrefix(trimmed, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, 0, true, err
		}
		return items, len(items), true, nil
	}

	var envelope struct {
		Items []json.RawMessage `json:"items"`
		Total int               `json:"total"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, 0, false, err
	}
	return envelope.Items, envelope.Total, false, nil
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
	t, _ := parseEUVDTime(s)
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
