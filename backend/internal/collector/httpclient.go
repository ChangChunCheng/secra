package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultUserAgent identifies SECRA v2 collectors politely to upstream advisory feeds.
	DefaultUserAgent = "SECRA/2.0 (+https://github.com/ChangChunCheng/secra)"
	// DefaultHTTPTimeout is the per-attempt HTTP client timeout.
	DefaultHTTPTimeout = 30 * time.Second
	// DefaultMaxRetries is the default number of retries after an initial failed attempt.
	DefaultMaxRetries = 4
	// DefaultBaseBackoff is the initial exponential backoff delay.
	DefaultBaseBackoff = 500 * time.Millisecond
	// DefaultMaxBackoff caps exponential backoff and Retry-After delays.
	DefaultMaxBackoff = 30 * time.Second
	// DefaultMaxResponseBytes limits GetBytes memory consumption (50 MiB).
	DefaultMaxResponseBytes int64 = 50 << 20
)

// HostRateLimit configures a per-host token bucket allowing Requests per Window.
// For example, NVD v2 without an API key is HostRateLimit{Requests: 5, Window: 30 * time.Second}.
type HostRateLimit struct {
	Requests int
	Window   time.Duration
	Burst    int // Optional burst capacity; defaults to Requests if <= 0.
}

func (l HostRateLimit) valid() bool {
	return l.Requests > 0 && l.Window > 0
}

func (l HostRateLimit) burst() float64 {
	if l.Burst > 0 {
		return float64(l.Burst)
	}
	return float64(l.Requests)
}

func (l HostRateLimit) ratePerSecond() float64 {
	return float64(l.Requests) / l.Window.Seconds()
}

// HTTPClientConfig configures a RateLimitedHTTPClient.
type HTTPClientConfig struct {
	UserAgent        string
	Timeout          time.Duration
	MaxRetries       int
	BaseBackoff      time.Duration
	MaxBackoff       time.Duration
	DefaultRateLimit *HostRateLimit
	HostLimits       map[string]HostRateLimit
	Transport        http.RoundTripper
	MaxResponseBytes int64
	Clock            func() time.Time
	RandFloat64      func() float64
}

// HTTPStatusError is returned by GetBytes / GetJSON when an upstream server responds with HTTP >= 400.
type HTTPStatusError struct {
	URL         string
	StatusCode  int
	BodySnippet string
}

func (e *HTTPStatusError) Error() string {
	if e.BodySnippet != "" {
		return fmt.Sprintf("HTTP %d from %s: %s", e.StatusCode, e.URL, e.BodySnippet)
	}
	return fmt.Sprintf("HTTP %d from %s", e.StatusCode, e.URL)
}

// RateLimitedHTTPClient is a polite HTTP client shared across Collectors with:
//   - Per-host token bucket rate limiting (requests/window)
//   - Custom SECRA User-Agent header
//   - Per-request timeout
//   - Exponential backoff with jitter on 429 / 5xx / transient network errors
//   - Honor of upstream Retry-After headers (delta-seconds or HTTP-date)
type RateLimitedHTTPClient struct {
	client           *http.Client
	userAgent        string
	maxRetries       int
	baseBackoff      time.Duration
	maxBackoff       time.Duration
	maxResponseBytes int64
	now              func() time.Time
	randFloat64      func() float64

	mu               sync.Mutex
	defaultRateLimit *HostRateLimit
	configuredLimits map[string]HostRateLimit
	buckets          map[string]*tokenBucket
}

// NewRateLimitedHTTPClient constructs a polite RateLimitedHTTPClient with safe defaults.
func NewRateLimitedHTTPClient(cfg HTTPClientConfig) *RateLimitedHTTPClient {
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}

	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries == 0 && cfg.BaseBackoff == 0 && cfg.MaxBackoff == 0 {
		// Apply standard defaults when zero-valued config is passed.
		maxRetries = DefaultMaxRetries
	}

	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}

	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = DefaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	maxRespBytes := cfg.MaxResponseBytes
	if maxRespBytes <= 0 {
		maxRespBytes = DefaultMaxResponseBytes
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	rnd := cfg.RandFloat64
	if rnd == nil {
		rnd = rand.Float64
	}

	configured := make(map[string]HostRateLimit, len(cfg.HostLimits))
	for host, lim := range cfg.HostLimits {
		k := normalizeHostKey(host)
		if k != "" && lim.valid() {
			configured[k] = lim
		}
	}

	var defaultLimit *HostRateLimit
	if cfg.DefaultRateLimit != nil && cfg.DefaultRateLimit.valid() {
		cp := *cfg.DefaultRateLimit
		defaultLimit = &cp
	}

	httpClient := &http.Client{
		Timeout:   timeout,
		Transport: cfg.Transport,
	}

	return &RateLimitedHTTPClient{
		client:           httpClient,
		userAgent:        ua,
		maxRetries:       maxRetries,
		baseBackoff:      baseBackoff,
		maxBackoff:       maxBackoff,
		maxResponseBytes: maxRespBytes,
		now:              clock,
		randFloat64:      rnd,
		defaultRateLimit: defaultLimit,
		configuredLimits: configured,
		buckets:          make(map[string]*tokenBucket),
	}
}

// SetHostLimit configures or replaces the token bucket rate limit for a specific host (or host:port).
func (c *RateLimitedHTTPClient) SetHostLimit(host string, limit HostRateLimit) {
	key := normalizeHostKey(host)
	if key == "" || !limit.valid() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.configuredLimits[key] = limit
	c.buckets[key] = newTokenBucket(limit, c.now)
}

// Do executes req with per-host rate limiting, User-Agent injection, and retries on 429/5xx/transient errors.
func (c *RateLimitedHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("http request and URL must not be nil")
	}

	ctx := req.Context()
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := c.waitForHost(ctx, req.URL); err != nil {
			return nil, err
		}

		attemptReq, err := c.prepareAttemptRequest(req, attempt)
		if err != nil {
			return nil, err
		}

		resp, err := c.client.Do(attemptReq)
		if err != nil {
			// Do not retry if the caller's context was canceled or expired.
			if ctx.Err() != nil {
				return nil, err
			}
			lastErr = err
			if !isRetryableNetworkError(err) || attempt == c.maxRetries {
				return nil, err
			}
			delay := c.backoffDelay(attempt)
			if sleepErr := sleepContext(ctx, delay); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}

		if shouldRetryStatus(resp.StatusCode) && attempt < c.maxRetries {
			delay := c.retryDelayForResponse(resp, attempt)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if sleepErr := sleepContext(ctx, delay); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}

		return resp, nil
	}

	return nil, lastErr
}

// GetBytes performs a polite rate-limited HTTP GET and returns the full response body, headers, and status code.
// Responses with HTTP status >= 400 also return an *HTTPStatusError.
func (c *RateLimitedHTTPClient) GetBytes(ctx context.Context, rawURL string, headers map[string]string) ([]byte, http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("build GET request for %s: %w", rawURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("read response body from %s: %w", rawURL, err)
	}
	if int64(len(body)) > c.maxResponseBytes {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("response body from %s exceeded max size %d bytes", rawURL, c.maxResponseBytes)
	}

	if resp.StatusCode >= 400 {
		return body, resp.Header, resp.StatusCode, &HTTPStatusError{
			URL:         rawURL,
			StatusCode:  resp.StatusCode,
			BodySnippet: truncateSnippet(string(body), 256),
		}
	}

	return body, resp.Header, resp.StatusCode, nil
}

// GetJSON performs a polite rate-limited HTTP GET and JSON-decodes the response body into dst.
func (c *RateLimitedHTTPClient) GetJSON(ctx context.Context, rawURL string, headers map[string]string, dst any) (http.Header, error) {
	reqHeaders := make(map[string]string, len(headers)+1)
	reqHeaders["Accept"] = "application/json"
	for k, v := range headers {
		reqHeaders[k] = v
	}

	body, respHeaders, _, err := c.GetBytes(ctx, rawURL, reqHeaders)
	if err != nil {
		return respHeaders, err
	}
	if dst != nil {
		if err := json.Unmarshal(body, dst); err != nil {
			return respHeaders, fmt.Errorf("decode JSON from %s: %w", rawURL, err)
		}
	}
	return respHeaders, nil
}

func (c *RateLimitedHTTPClient) prepareAttemptRequest(orig *http.Request, attempt int) (*http.Request, error) {
	cloned := orig.Clone(orig.Context())
	if cloned.Header.Get("User-Agent") == "" {
		cloned.Header.Set("User-Agent", c.userAgent)
	}
	if attempt > 0 && orig.Body != nil {
		if orig.GetBody == nil {
			return nil, errors.New("cannot retry request with non-replayable body")
		}
		body, err := orig.GetBody()
		if err != nil {
			return nil, fmt.Errorf("replay request body for retry: %w", err)
		}
		cloned.Body = body
	}
	return cloned, nil
}

func (c *RateLimitedHTTPClient) waitForHost(ctx context.Context, target *url.URL) error {
	bucket := c.bucketForURL(target)
	if bucket == nil {
		return nil
	}
	return bucket.wait(ctx)
}

func (c *RateLimitedHTTPClient) bucketForURL(target *url.URL) *tokenBucket {
	if target == nil {
		return nil
	}
	hostPort := normalizeHostKey(target.Host)
	hostname := normalizeHostKey(target.Hostname())

	c.mu.Lock()
	defer c.mu.Unlock()

	// Prefer exact host:port configuration first, then hostname, then default rate limit.
	if b, ok := c.buckets[hostPort]; ok {
		return b
	}
	if lim, ok := c.configuredLimits[hostPort]; ok {
		b := newTokenBucket(lim, c.now)
		c.buckets[hostPort] = b
		return b
	}

	if hostname != "" && hostname != hostPort {
		if b, ok := c.buckets[hostname]; ok {
			return b
		}
		if lim, ok := c.configuredLimits[hostname]; ok {
			b := newTokenBucket(lim, c.now)
			c.buckets[hostname] = b
			return b
		}
	}

	if c.defaultRateLimit != nil {
		key := hostPort
		if key == "" {
			key = hostname
		}
		if key == "" {
			return nil
		}
		b := newTokenBucket(*c.defaultRateLimit, c.now)
		c.buckets[key] = b
		return b
	}

	return nil
}

func (c *RateLimitedHTTPClient) retryDelayForResponse(resp *http.Response, attempt int) time.Duration {
	if resp != nil {
		if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), c.now()); ok {
			if ra > c.maxBackoff {
				return c.maxBackoff
			}
			return ra
		}
	}
	return c.backoffDelay(attempt)
}

func (c *RateLimitedHTTPClient) backoffDelay(attempt int) time.Duration {
	// Exponential backoff: base * 2^attempt, capped at maxBackoff, with +/- 25% jitter (0.75..1.25x).
	scale := math.Pow(2, float64(attempt))
	raw := float64(c.baseBackoff) * scale
	if raw > float64(c.maxBackoff) {
		raw = float64(c.maxBackoff)
	}
	jitterFactor := 0.75 + 0.5*c.randFloat64()
	delay := time.Duration(raw * jitterFactor)
	if delay > c.maxBackoff {
		delay = c.maxBackoff
	}
	if delay < 0 {
		delay = 0
	}
	return delay
}

func shouldRetryStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || (statusCode >= 500 && statusCode <= 599)
}

func isRetryableNetworkError(err error) bool {
	if err == nil {
		return false
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		msg := strings.ToLower(urlErr.Err.Error())
		if strings.Contains(msg, "unsupported protocol scheme") || strings.Contains(msg, "stopped after") {
			return false
		}
	}
	return true
}

func parseRetryAfter(headerVal string, now time.Time) (time.Duration, bool) {
	raw := strings.TrimSpace(headerVal)
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0, true
		}
		return d, true
	}
	return 0, false
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func normalizeHostKey(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// tokenBucket implements a continuous-refill, reservation-based token bucket safe for concurrent callers.
type tokenBucket struct {
	mu          sync.Mutex
	ratePerSec  float64
	burst       float64
	tokens      float64
	lastRefill  time.Time
	now         func() time.Time
}

func newTokenBucket(limit HostRateLimit, clock func() time.Time) *tokenBucket {
	burst := limit.burst()
	return &tokenBucket{
		ratePerSec: limit.ratePerSecond(),
		burst:      burst,
		tokens:     burst,
		lastRefill: clock(),
		now:        clock,
	}
}

func (b *tokenBucket) wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	b.mu.Lock()
	now := b.now()
	if elapsed := now.Sub(b.lastRefill); elapsed > 0 {
		b.tokens += elapsed.Seconds() * b.ratePerSec
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.lastRefill = now
	}

	b.tokens -= 1.0
	if b.tokens >= 0 {
		b.mu.Unlock()
		return nil
	}

	waitDur := time.Duration((-b.tokens / b.ratePerSec) * float64(time.Second))
	b.mu.Unlock()

	if err := sleepContext(ctx, waitDur); err != nil {
		// Refund reserved token if caller canceled while waiting.
		b.mu.Lock()
		b.tokens += 1.0
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.mu.Unlock()
		return err
	}
	return nil
}
