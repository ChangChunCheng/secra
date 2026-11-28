package generic

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// DefaultMaxItems bounds how many advisories a single collector run fetches when not configured.
	DefaultMaxItems = 200
	// DefaultMaxSeenGUIDs caps the cursor dedup set size persisted in sources.cursor_state.
	DefaultMaxSeenGUIDs = 500
	// DefaultRegion is used when no region is specified on a Source or Config.
	DefaultRegion = "GLOBAL"
)

// NormalizeSeverity maps vendor/CSAF/RSS severity strings to canonical SECRA severity labels.
func NormalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT":
		return string(domain.SeverityCritical)
	case "HIGH", "IMPORTANT", "SEVERE":
		return string(domain.SeverityHigh)
	case "MEDIUM", "MODERATE", "MED":
		return string(domain.SeverityMedium)
	case "LOW", "MINOR":
		return string(domain.SeverityLow)
	case "INFO", "INFORMATIONAL", "NONE":
		return string(domain.SeverityInfo)
	default:
		return ""
	}
}

// SeverityFromCVSS converts a numeric CVSS score (0.0-10.0) into a canonical severity string.
func SeverityFromCVSS(score float64) string {
	return string(ingest.SeverityFromCVSS(score))
}

// SeverityRank returns a numeric severity rank (higher = more severe).
func SeverityRank(sev string) int {
	return domain.Severity(strings.ToUpper(strings.TrimSpace(sev))).Rank()
}

// ParseTimestamp parses common ISO-8601, RFC3339, RFC1123, and vendor date/time formats into UTC.
func ParseTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05",
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"Mon, 02 Jan 2006 15:04:05 +0000",
		"Mon, 2 Jan 2006 15:04:05 +0000",
		"02 Jan 2006 15:04:05 MST",
		"2 Jan 2006 15:04:05 MST",
		"2006-01-02",
		"Jan 2, 2006",
		"Jan 02, 2006",
		"January 2, 2006",
		"2006/01/02",
	}

	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ConfigString returns the first non-empty trimmed string value found for any of the given keys.
func ConfigString(cfg map[string]any, keys ...string) string {
	if len(cfg) == 0 {
		return ""
	}
	for _, k := range keys {
		val, ok := cfg[k]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		default:
			if trimmed := strings.TrimSpace(fmt.Sprint(v)); trimmed != "" && trimmed != "<nil>" {
				return trimmed
			}
		}
	}
	return ""
}

// ConfigInt extracts an integer configuration value for the first matching key.
func ConfigInt(cfg map[string]any, keys ...string) (int, bool) {
	if len(cfg) == 0 {
		return 0, false
	}
	for _, k := range keys {
		val, ok := cfg[k]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case int:
			return v, true
		case int64:
			return int(v), true
		case float64:
			return int(math.Trunc(v)), true
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return parsed, true
			}
		}
	}
	return 0, false
}

// ConfigBool extracts a boolean configuration value for the first matching key.
func ConfigBool(cfg map[string]any, keys ...string) (bool, bool) {
	if len(cfg) == 0 {
		return false, false
	}
	for _, k := range keys {
		val, ok := cfg[k]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case bool:
			return v, true
		case string:
			if parsed, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
				return parsed, true
			}
		}
	}
	return false, false
}

// ResolveURL resolves ref against baseURL, returning ref unchanged if resolution fails.
func ResolveURL(baseURL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	refURL, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	if refURL.IsAbs() {
		return refURL.String()
	}
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || !base.IsAbs() {
		return ref
	}
	return base.ResolveReference(refURL).String()
}

// BuildAuthHeaders builds optional HTTP authentication headers from auth_header and auth_token settings.
func BuildAuthHeaders(authHeader, authToken string) map[string]string {
	header := strings.TrimSpace(authHeader)
	token := strings.TrimSpace(authToken)
	if token == "" {
		return nil
	}
	if header == "" {
		header = "Authorization"
		if !strings.Contains(token, " ") {
			token = "Bearer " + token
		}
	}
	return map[string]string{header: token}
}

// ParseCPE extracts (vendor, product, version) from a CPE 2.3 or CPE 2.2 URI string.
func ParseCPE(raw string) (vendor, product, version string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", ""
	}

	if strings.HasPrefix(strings.ToLower(s), "cpe:2.3:") {
		parts := splitCPE23(s)
		if len(parts) >= 5 {
			vendor = cleanCPEField(parts[3])
			product = cleanCPEField(parts[4])
		}
		if len(parts) >= 6 {
			version = cleanCPEField(parts[5])
		}
		return vendor, product, version
	}

	if strings.HasPrefix(strings.ToLower(s), "cpe:/") {
		body := s[len("cpe:/"):]
		parts := strings.Split(body, ":")
		if len(parts) >= 3 {
			vendor = cleanCPEField(parts[1])
			product = cleanCPEField(parts[2])
		}
		if len(parts) >= 4 {
			version = cleanCPEField(parts[3])
		}
	}
	return vendor, product, version
}

func splitCPE23(s string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ':' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, cur.String())
	return parts
}

func cleanCPEField(val string) string {
	v := strings.TrimSpace(val)
	if v == "" || v == "*" || v == "-" {
		return ""
	}
	if unesc, err := url.QueryUnescape(v); err == nil {
		v = unesc
	}
	return strings.ToLower(strings.TrimSpace(v))
}

// ParsePURL extracts (ecosystem, vendor/namespace, product/name, version) from a Package URL (pkg:type/[namespace/]name[@version]).
func ParsePURL(raw string) (ecosystem, vendor, product, version string) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "pkg:") {
		return "", "", "", ""
	}
	body := s[4:]
	// Strip qualifiers (?...) and subpath (#...).
	if idx := strings.IndexAny(body, "?#"); idx >= 0 {
		body = body[:idx]
	}
	if at := strings.LastIndex(body, "@"); at >= 0 {
		version = strings.TrimSpace(body[at+1:])
		if unesc, err := url.PathUnescape(version); err == nil {
			version = unesc
		}
		body = body[:at]
	}

	slash := strings.Index(body, "/")
	if slash < 0 {
		return strings.ToLower(strings.TrimSpace(body)), "", "", version
	}
	ecosystem = strings.ToLower(strings.TrimSpace(body[:slash]))
	rest := strings.Trim(body[slash+1:], "/")
	if rest == "" {
		return ecosystem, "", "", version
	}

	parts := strings.Split(rest, "/")
	if len(parts) == 1 {
		product = normalizePURLSegment(parts[0])
	} else {
		vendor = normalizePURLSegment(strings.Join(parts[:len(parts)-1], "/"))
		product = normalizePURLSegment(parts[len(parts)-1])
	}
	return ecosystem, vendor, product, version
}

func normalizePURLSegment(s string) string {
	if unesc, err := url.PathUnescape(s); err == nil {
		s = unesc
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// NormalizeIdentifier normalizes a vendor or product name for NormalizedAffectedPackage fields.
func NormalizeIdentifier(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevSep := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_':
			b.WriteRune(r)
			prevSep = false
		case r == ' ' || r == '/' || r == ':':
			if !prevSep && b.Len() > 0 {
				b.WriteByte('_')
				prevSep = true
			}
		}
	}
	return strings.Trim(b.String(), "_-")
}

// LoadCursorState reads last_published_at / last_updated_at and seen_guids / seen_ids from a FetchRequest cursor map.
func LoadCursorState(cursor map[string]any) (time.Time, map[string]struct{}) {
	seen := make(map[string]struct{})
	if len(cursor) == 0 {
		return time.Time{}, seen
	}

	var lastTS time.Time
	for _, key := range []string{"last_published_at", "last_updated_at", "last_modified"} {
		if raw := ConfigString(cursor, key); raw != "" {
			if parsed, ok := ParseTimestamp(raw); ok {
				lastTS = parsed
				break
			}
		}
	}

	for _, key := range []string{"seen_guids", "seen_ids"} {
		raw, ok := cursor[key]
		if !ok || raw == nil {
			continue
		}
		switch list := raw.(type) {
		case []string:
			for _, id := range list {
				if trimmed := strings.TrimSpace(id); trimmed != "" {
					seen[trimmed] = struct{}{}
				}
			}
		case []any:
			for _, elem := range list {
				if trimmed := strings.TrimSpace(fmt.Sprint(elem)); trimmed != "" && trimmed != "<nil>" {
					seen[trimmed] = struct{}{}
				}
			}
		}
	}
	return lastTS, seen
}

// BuildCursorState constructs a deterministic JSON-serializable cursor map for persistence.
func BuildCursorState(lastTS time.Time, seen map[string]struct{}, maxSeen int) map[string]any {
	if maxSeen <= 0 {
		maxSeen = DefaultMaxSeenGUIDs
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			ids = append(ids, trimmed)
		}
	}
	sort.Strings(ids)
	if len(ids) > maxSeen {
		ids = ids[len(ids)-maxSeen:]
	}

	out := map[string]any{
		"seen_guids": ids,
	}
	if !lastTS.IsZero() {
		out["last_published_at"] = lastTS.UTC().Format(time.RFC3339)
	}
	return out
}

// EnsureHTTPClient returns client if non-nil, or constructs a default RateLimitedHTTPClient.
func EnsureHTTPClient(client *collector.RateLimitedHTTPClient) *collector.RateLimitedHTTPClient {
	if client != nil {
		return client
	}
	return collector.NewRateLimitedHTTPClient(collector.HTTPClientConfig{})
}

// TruncateSummary trims text cleanly to maxRunes for advisory summary fields.
func TruncateSummary(text string, maxRunes int) string {
	s := strings.TrimSpace(text)
	if s == "" || maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

// DedupeReferences removes duplicate references by URL while preserving first-seen order.
func DedupeReferences(refs []collector.NormalizedReference) []collector.NormalizedReference {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	out := make([]collector.NormalizedReference, 0, len(refs))
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		r.URL = u
		r.RefType = strings.TrimSpace(r.RefType)
		r.Label = strings.TrimSpace(r.Label)
		out = append(out, r)
	}
	return out
}

// DedupeAffectedPackages removes duplicate NormalizedAffectedPackage records deterministically.
func DedupeAffectedPackages(pkgs []collector.NormalizedAffectedPackage) []collector.NormalizedAffectedPackage {
	if len(pkgs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(pkgs))
	out := make([]collector.NormalizedAffectedPackage, 0, len(pkgs))
	for _, p := range pkgs {
		p.VendorNorm = strings.ToLower(strings.TrimSpace(p.VendorNorm))
		p.ProductNorm = strings.ToLower(strings.TrimSpace(p.ProductNorm))
		p.CPE = strings.TrimSpace(p.CPE)
		p.PURL = strings.TrimSpace(p.PURL)
		p.Ecosystem = strings.ToLower(strings.TrimSpace(p.Ecosystem))
		p.VersionStart = strings.TrimSpace(p.VersionStart)
		p.VersionEnd = strings.TrimSpace(p.VersionEnd)
		p.FixedVersion = strings.TrimSpace(p.FixedVersion)
		if p.VendorNorm == "" && p.ProductNorm == "" && p.CPE == "" && p.PURL == "" {
			continue
		}
		if !p.VersionScheme.IsValid() {
			p.VersionScheme = domain.VersionSchemeUnknown
		}
		key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%t|%s|%t|%s",
			p.VendorNorm, p.ProductNorm, p.CPE, p.PURL, p.Ecosystem,
			p.VersionScheme, p.VersionStart, p.VersionStartInclusive,
			p.VersionEnd, p.VersionEndInclusive, p.FixedVersion,
		)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.VendorNorm != b.VendorNorm {
			return a.VendorNorm < b.VendorNorm
		}
		if a.ProductNorm != b.ProductNorm {
			return a.ProductNorm < b.ProductNorm
		}
		if a.VersionStart != b.VersionStart {
			return a.VersionStart < b.VersionStart
		}
		if a.VersionEnd != b.VersionEnd {
			return a.VersionEnd < b.VersionEnd
		}
		if a.FixedVersion != b.FixedVersion {
			return a.FixedVersion < b.FixedVersion
		}
		return a.CPE < b.CPE
	})
	return out
}

// MergeTags returns a sorted, deduplicated slice of non-empty tags.
func MergeTags(groups ...[]string) []string {
	var flat []string
	for _, g := range groups {
		flat = append(flat, g...)
	}
	res := ingest.NormalizeTags(flat)
	if len(res) == 0 {
		return nil
	}
	return res
}
