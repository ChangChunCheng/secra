package channels

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	defaultHTTPTimeout = 15 * time.Second
	maxErrorBodyBytes  = 512
)

// AlertItem captures a single Vulnerability, Pre-CVE Advisory, or Team Exposure
// included in an outbound alert notification or scheduled digest.
type AlertItem struct {
	CVEID           string                 `json:"cve_id,omitempty"`
	ExternalID      string                 `json:"external_id,omitempty"`
	Title           string                 `json:"title"`
	Severity        domain.Severity        `json:"severity"`
	CVSSScore       *float64               `json:"cvss_score,omitempty"`
	IsKEV           bool                   `json:"is_kev"`
	IsPreCVE        bool                   `json:"is_pre_cve,omitempty"`
	Region          string                 `json:"region,omitempty"`
	SourceSlug      string                 `json:"source_slug,omitempty"`
	MatchConfidence domain.MatchConfidence `json:"match_confidence,omitempty"`
	AssetNames      []string               `json:"asset_names,omitempty"`
	Summary         string                 `json:"summary,omitempty"`
	Remediation     string                 `json:"remediation,omitempty"`
	FixedVersion    string                 `json:"fixed_version,omitempty"`
	LinkURL         string                 `json:"link_url,omitempty"`
	Timestamp       time.Time              `json:"timestamp"`
}

// AlertPayload is the canonical notification envelope passed to every Notification Channel.
type AlertPayload struct {
	DeliveryID  string      `json:"delivery_id"`
	TeamID      string      `json:"team_id"`
	TeamName    string      `json:"team_name"`
	RuleID      string      `json:"rule_id,omitempty"`
	RuleName    string      `json:"rule_name,omitempty"`
	IsDigest    bool        `json:"is_digest"`
	IsTest      bool        `json:"is_test"`
	Message     string      `json:"message,omitempty"`
	Items       []AlertItem `json:"items"`
	GeneratedAt time.Time   `json:"generated_at"`
}

// Notifier delivers an AlertPayload to a specific Notification Channel destination.
type Notifier interface {
	Type() domain.ChannelType
	Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error
}

// ConfigValidator is optionally implemented by Notifiers that perform channel-specific
// configuration validation before saving or dispatching.
type ConfigValidator interface {
	ValidateConfig(cfg map[string]any) error
}

// Registry maps domain.ChannelType values to their configured Notifier implementations.
type Registry struct {
	mu        sync.RWMutex
	notifiers map[domain.ChannelType]Notifier
}

// NewRegistry constructs a Registry pre-populated with all 5 Phase 1 Notification Channels:
// Email (SMTP), Slack (Block Kit), Microsoft Teams (Adaptive Card), Discord (Rich Embed),
// and Generic Webhook (JSON + HMAC-SHA256).
func NewRegistry(httpClient *http.Client) *Registry {
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	r := &Registry{
		notifiers: make(map[domain.ChannelType]Notifier, 5),
	}
	r.Register(NewEmailNotifier())
	r.Register(NewSlackNotifier(client))
	r.Register(NewTeamsNotifier(client))
	r.Register(NewDiscordNotifier(client))
	r.Register(NewWebhookNotifier(client))
	return r
}

// Register adds or replaces a Notifier for its ChannelType.
func (r *Registry) Register(n Notifier) {
	if r == nil || n == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notifiers[n.Type()] = n
}

// Get retrieves the Notifier registered for channelType.
func (r *Registry) Get(channelType domain.ChannelType) (Notifier, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: notification registry is nil", domain.ErrInvalidInput)
	}
	r.mu.RLock()
	n, ok := r.notifiers[channelType]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unsupported notification channel type %q", domain.ErrInvalidInput, channelType)
	}
	return n, nil
}

// ValidateConfig validates cfg using the registered Notifier's ConfigValidator if implemented.
func (r *Registry) ValidateConfig(channelType domain.ChannelType, cfg map[string]any) error {
	n, err := r.Get(channelType)
	if err != nil {
		return err
	}
	if v, ok := n.(ConfigValidator); ok {
		return v.ValidateConfig(cfg)
	}
	return nil
}

// ValidateConfig validates a channel configuration map against the built-in Phase 1 validators.
func ValidateConfig(channelType domain.ChannelType, cfg map[string]any) error {
	return NewRegistry(nil).ValidateConfig(channelType, cfg)
}

// --- Shared formatting & config parsing helpers ---

func payloadEventKind(p AlertPayload) string {
	switch {
	case p.IsTest:
		return "alert.test"
	case p.IsDigest:
		return "alert.digest"
	default:
		return "alert.triggered"
	}
}

func payloadHeadline(p AlertPayload) string {
	if p.IsTest {
		if p.TeamName != "" {
			return fmt.Sprintf("SECRA Test Notification (%s)", p.TeamName)
		}
		return "SECRA Test Notification"
	}
	count := len(p.Items)
	if p.IsDigest {
		rule := firstNonEmpty(p.RuleName, "Scheduled Digest")
		return fmt.Sprintf("SECRA Digest: %s (%d items)", rule, count)
	}
	if count == 1 {
		item := p.Items[0]
		id := itemIdentifier(item)
		sev := effectiveSeverity(item.Severity)
		kevTag := ""
		if item.IsKEV {
			kevTag = " [KEV]"
		}
		if id != "" {
			return fmt.Sprintf("[%s]%s %s — %s", sev, kevTag, id, truncateString(item.Title, 90))
		}
		return fmt.Sprintf("[%s]%s %s", sev, kevTag, truncateString(item.Title, 100))
	}
	highest := highestPayloadSeverity(p)
	rule := firstNonEmpty(p.RuleName, "Alert")
	return fmt.Sprintf("[%s] SECRA %s: %d alerts triggered", highest, rule, count)
}

func highestPayloadSeverity(p AlertPayload) domain.Severity {
	best := domain.SeverityInfo
	if len(p.Items) == 0 {
		return best
	}
	best = domain.SeverityUnknown
	for _, it := range p.Items {
		if it.Severity.Rank() > best.Rank() {
			best = it.Severity
		}
	}
	if best == "" {
		return domain.SeverityUnknown
	}
	return best
}

func countKEVItems(items []AlertItem) int {
	n := 0
	for _, it := range items {
		if it.IsKEV {
			n++
		}
	}
	return n
}

func itemIdentifier(item AlertItem) string {
	if s := strings.TrimSpace(item.CVEID); s != "" {
		return s
	}
	if s := strings.TrimSpace(item.ExternalID); s != "" {
		return s
	}
	if item.IsPreCVE {
		return "Pre-CVE Advisory"
	}
	return ""
}

func effectiveSeverity(sev domain.Severity) domain.Severity {
	if sev == "" {
		return domain.SeverityUnknown
	}
	return sev
}

func severityHexColor(sev domain.Severity) string {
	switch sev {
	case domain.SeverityCritical:
		return "#DC2626"
	case domain.SeverityHigh:
		return "#EA580C"
	case domain.SeverityMedium:
		return "#D97706"
	case domain.SeverityLow:
		return "#2563EB"
	case domain.SeverityInfo:
		return "#0891B2"
	default:
		return "#6B7280"
	}
}

func severityDecimalColor(sev domain.Severity) int {
	switch sev {
	case domain.SeverityCritical:
		return 0xDC2626
	case domain.SeverityHigh:
		return 0xEA580C
	case domain.SeverityMedium:
		return 0xD97706
	case domain.SeverityLow:
		return 0x2563EB
	case domain.SeverityInfo:
		return 0x0891B2
	default:
		return 0x6B7280
	}
}

func severityAdaptiveStyle(sev domain.Severity) string {
	switch sev {
	case domain.SeverityCritical, domain.SeverityHigh:
		return "attention"
	case domain.SeverityMedium:
		return "warning"
	case domain.SeverityLow, domain.SeverityInfo:
		return "accent"
	default:
		return "emphasis"
	}
}

func formatCVSS(score *float64) string {
	if score == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.1f", *score)
}

func formatTimestamp(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func truncateString(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 || len([]rune(s)) <= maxLen {
		return s
	}
	runes := []rune(s)
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func configString(cfg map[string]any, keys ...string) string {
	if len(cfg) == 0 {
		return ""
	}
	for _, k := range keys {
		raw, ok := cfg[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if t := strings.TrimSpace(v); t != "" {
				return t
			}
		case fmt.Stringer:
			if t := strings.TrimSpace(v.String()); t != "" {
				return t
			}
		}
	}
	return ""
}

func configInt(cfg map[string]any, keys ...string) (int, bool) {
	if len(cfg) == 0 {
		return 0, false
	}
	for _, k := range keys {
		raw, ok := cfg[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			return v, true
		case int32:
			return int(v), true
		case int64:
			return int(v), true
		case float64:
			return int(v), true
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func configBool(cfg map[string]any, keys ...string) (bool, bool) {
	if len(cfg) == 0 {
		return false, false
	}
	for _, k := range keys {
		raw, ok := cfg[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case bool:
			return v, true
		case string:
			if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
				return b, true
			}
		}
	}
	return false, false
}

func configStringSlice(cfg map[string]any, keys ...string) []string {
	if len(cfg) == 0 {
		return nil
	}
	for _, k := range keys {
		raw, ok := cfg[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case []string:
			out := make([]string, 0, len(v))
			for _, item := range v {
				if t := strings.TrimSpace(item); t != "" {
					out = append(out, t)
				}
			}
			if len(out) > 0 {
				return out
			}
		case []any:
			out := make([]string, 0, len(v))
			for _, item := range v {
				if s, ok := item.(string); ok {
					if t := strings.TrimSpace(s); t != "" {
						out = append(out, t)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		case string:
			parts := strings.Split(v, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if t := strings.TrimSpace(p); t != "" {
					out = append(out, t)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

func configStringMap(cfg map[string]any, key string) map[string]string {
	if len(cfg) == 0 {
		return nil
	}
	raw, ok := cfg[key]
	if !ok || raw == nil {
		return nil
	}
	out := make(map[string]string)
	switch m := raw.(type) {
	case map[string]string:
		for k, v := range m {
			if tk := strings.TrimSpace(k); tk != "" {
				out[tk] = v
			}
		}
	case map[string]any:
		for k, v := range m {
			if tk := strings.TrimSpace(k); tk != "" {
				if s, ok := v.(string); ok {
					out[tk] = s
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateHTTPURL(raw, fieldName string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: %s is required", domain.ErrInvalidInput, fieldName)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s: %v", domain.ErrInvalidInput, fieldName, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: %s must be an http or https URL with a host", domain.ErrInvalidInput, fieldName)
	}
	return u, nil
}

func readErrorBody(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	return strings.TrimSpace(string(data))
}
