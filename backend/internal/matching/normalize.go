package matching

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// ParsedCPE represents a parsed CPE 2.3 (or legacy CPE 2.2 URI) identifier.
type ParsedCPE struct {
	Raw     string
	Part    string // "a" (application), "o" (operating system), "h" (hardware)
	Vendor  string // normalized vendor
	Product string // normalized product
	Version string // empty when wildcard ("*") or NA ("-")
	Update  string // empty when wildcard ("*") or NA ("-")
}

// ParsedPURL represents a parsed Package URL (pkg:type/namespace/name@version?qualifiers#subpath).
type ParsedPURL struct {
	Raw        string
	Type       string            // lowercase ecosystem type (golang, npm, pypi, maven, deb, rpm, etc.)
	Namespace  string            // optional namespace (normalized lowercase)
	Name       string            // package name (normalized lowercase)
	Version    string            // optional version
	Qualifiers map[string]string // optional ?k=v pairs
	Subpath    string            // optional #subpath
}

// CanonicalName returns the normalized "namespace/name" (or "name" when namespace is empty).
func (p *ParsedPURL) CanonicalName() string {
	if p == nil {
		return ""
	}
	if p.Namespace == "" {
		return p.Name
	}
	return p.Namespace + "/" + p.Name
}

// NormalizeIdentifier normalizes a vendor or product identifier to a deterministic
// lowercase canonical form suitable for cross-source matching.
//
// Whitespace, hyphens, and underscores collapse to single underscores so that
// "Cisco IOS-XE", "cisco_ios_xe", and "ios xe" normalize consistently.
// Dots and slashes are preserved for module/package namespaces such as "golang.org/x/crypto".
func NormalizeIdentifier(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}

	var b strings.Builder
	b.Grow(len(s))
	lastSep := false

	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastSep = false
		case r == '.' || r == '/' || r == '@':
			b.WriteRune(r)
			lastSep = false
		case unicode.IsSpace(r) || r == '-' || r == '_':
			if !lastSep && b.Len() > 0 {
				b.WriteByte('_')
				lastSep = true
			}
		}
	}

	return strings.Trim(b.String(), "_")
}

// ParseCPE parses a CPE 2.3 formatted string (cpe:2.3:part:vendor:product:version:...)
// or a legacy CPE 2.2 URI (cpe:/part:vendor:product:version).
func ParseCPE(raw string) (*ParsedCPE, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty CPE string", domain.ErrInvalidInput)
	}

	lower := strings.ToLower(trimmed)
	var fields []string

	switch {
	case strings.HasPrefix(lower, "cpe:2.3:"):
		rest := trimmed[len("cpe:2.3:"):]
		fields = splitEscaped(rest, ':')
		if len(fields) < 3 {
			return nil, fmt.Errorf("%w: invalid CPE 2.3 string %q", domain.ErrInvalidInput, raw)
		}
	case strings.HasPrefix(lower, "cpe:/"):
		rest := trimmed[len("cpe:/"):]
		fields = splitEscaped(rest, ':')
		if len(fields) < 3 {
			return nil, fmt.Errorf("%w: invalid CPE 2.2 string %q", domain.ErrInvalidInput, raw)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported CPE prefix in %q", domain.ErrInvalidInput, raw)
	}

	part := normalizeCPEValue(fields[0])
	if part != "" && part != "a" && part != "o" && part != "h" {
		return nil, fmt.Errorf("%w: invalid CPE part %q in %q", domain.ErrInvalidInput, part, raw)
	}

	vendor := NormalizeIdentifier(unescapeCPE(normalizeCPEValue(fields[1])))
	product := NormalizeIdentifier(unescapeCPE(normalizeCPEValue(fields[2])))
	if vendor == "" && product == "" {
		return nil, fmt.Errorf("%w: CPE %q lacks vendor and product", domain.ErrInvalidInput, raw)
	}

	var version, update string
	if len(fields) > 3 {
		version = unescapeCPE(normalizeCPEValue(fields[3]))
	}
	if len(fields) > 4 {
		update = unescapeCPE(normalizeCPEValue(fields[4]))
	}

	return &ParsedCPE{
		Raw:     trimmed,
		Part:    part,
		Vendor:  vendor,
		Product: product,
		Version: version,
		Update:  update,
	}, nil
}

// MatchCPE reports whether two parsed CPEs refer to the same product (part + vendor + product).
// Wildcards ("*" / empty) in Part are allowed; vendor and product must match when present.
func MatchCPE(assetCPE, pkgCPE *ParsedCPE) bool {
	if assetCPE == nil || pkgCPE == nil {
		return false
	}
	if assetCPE.Part != "" && pkgCPE.Part != "" && assetCPE.Part != pkgCPE.Part {
		return false
	}
	if assetCPE.Product == "" || pkgCPE.Product == "" || assetCPE.Product != pkgCPE.Product {
		return false
	}
	if assetCPE.Vendor != "" && pkgCPE.Vendor != "" && assetCPE.Vendor != pkgCPE.Vendor {
		return false
	}
	return true
}

// ParsePURL parses a Package URL per the purl-spec (pkg:type/namespace/name@version?qualifiers#subpath).
func ParsePURL(raw string) (*ParsedPURL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty PURL string", domain.ErrInvalidInput)
	}

	lowerPrefix := strings.ToLower(trimmed)
	if !strings.HasPrefix(lowerPrefix, "pkg:") {
		return nil, fmt.Errorf("%w: PURL must start with pkg: (%q)", domain.ErrInvalidInput, raw)
	}
	rest := trimmed[len("pkg:"):]
	rest = strings.TrimLeft(rest, "/")

	parsed := &ParsedPURL{
		Raw:        trimmed,
		Qualifiers: make(map[string]string),
	}

	// 1. Optional #subpath
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		sub, err := url.PathUnescape(rest[idx+1:])
		if err != nil {
			sub = rest[idx+1:]
		}
		parsed.Subpath = strings.Trim(sub, "/")
		rest = rest[:idx]
	}

	// 2. Optional ?qualifiers
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQ := rest[idx+1:]
		rest = rest[:idx]
		for _, pair := range strings.Split(rawQ, "&") {
			if pair == "" {
				continue
			}
			k, v, hasVal := strings.Cut(pair, "=")
			if !hasVal {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			if unesc, err := url.QueryUnescape(v); err == nil {
				v = unesc
			}
			if k != "" {
				parsed.Qualifiers[k] = v
			}
		}
	}

	// 3. Extract type (before first '/')
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx <= 0 {
		return nil, fmt.Errorf("%w: PURL missing type/name separator (%q)", domain.ErrInvalidInput, raw)
	}
	parsed.Type = strings.ToLower(strings.TrimSpace(rest[:slashIdx]))
	pathPart := strings.TrimLeft(rest[slashIdx+1:], "/")
	if parsed.Type == "" || pathPart == "" {
		return nil, fmt.Errorf("%w: PURL missing type or name (%q)", domain.ErrInvalidInput, raw)
	}

	// 4. Optional @version (take the LAST '@' so scoped npm packages like @babel/core@7.24.0 parse cleanly).
	if atIdx := strings.LastIndexByte(pathPart, '@'); atIdx > 0 {
		// Ensure '@' is not the leading character of the last segment (e.g. "pkg:npm/@scope").
		lastSlash := strings.LastIndexByte(pathPart, '/')
		if atIdx > lastSlash+1 {
			verRaw := pathPart[atIdx+1:]
			if unesc, err := url.PathUnescape(verRaw); err == nil {
				verRaw = unesc
			}
			parsed.Version = strings.TrimSpace(verRaw)
			pathPart = pathPart[:atIdx]
		}
	}

	// 5. Split namespace and name at last '/'.
	pathPart = strings.Trim(pathPart, "/")
	if pathPart == "" {
		return nil, fmt.Errorf("%w: PURL missing package name (%q)", domain.ErrInvalidInput, raw)
	}

	var nsRaw, nameRaw string
	if lastSlash := strings.LastIndexByte(pathPart, '/'); lastSlash >= 0 {
		nsRaw = pathPart[:lastSlash]
		nameRaw = pathPart[lastSlash+1:]
	} else {
		nameRaw = pathPart
	}

	if unesc, err := url.PathUnescape(nsRaw); err == nil {
		nsRaw = unesc
	}
	if unesc, err := url.PathUnescape(nameRaw); err == nil {
		nameRaw = unesc
	}

	parsed.Namespace = normalizePURLSegment(parsed.Type, nsRaw, true)
	parsed.Name = normalizePURLSegment(parsed.Type, nameRaw, false)
	if parsed.Name == "" {
		return nil, fmt.Errorf("%w: PURL missing package name (%q)", domain.ErrInvalidInput, raw)
	}

	return parsed, nil
}

// MatchPURL reports whether two parsed PURLs identify the same package (type + namespace + name).
func MatchPURL(assetPURL, pkgPURL *ParsedPURL) bool {
	if assetPURL == nil || pkgPURL == nil {
		return false
	}
	if assetPURL.Type != pkgPURL.Type {
		return false
	}
	if assetPURL.Name == "" || assetPURL.Name != pkgPURL.Name {
		return false
	}

	if assetPURL.Namespace == pkgPURL.Namespace {
		return true
	}

	// OS package ecosystems (deb, rpm, apk) may omit distro namespace on one side (e.g. pkg:deb/openssl vs pkg:deb/debian/openssl).
	if assetPURL.Namespace == "" || pkgPURL.Namespace == "" {
		switch assetPURL.Type {
		case "deb", "rpm", "apk":
			return true
		}
	}
	return false
}

// DeriveIdentifiers extracts normalized vendor, product, and version from explicit fields
// with deterministic fallback to CPE 2.3 and PURL when explicit fields are empty.
func DeriveIdentifiers(vendor, product, version, cpeStr, purlStr string) (normVendor, normProduct, effVersion string) {
	normVendor = NormalizeIdentifier(vendor)
	normProduct = NormalizeIdentifier(product)
	effVersion = strings.TrimSpace(version)

	if strings.TrimSpace(cpeStr) != "" {
		if parsed, err := ParseCPE(cpeStr); err == nil {
			if normVendor == "" {
				normVendor = parsed.Vendor
			}
			if normProduct == "" {
				normProduct = parsed.Product
			}
			if effVersion == "" && parsed.Version != "" {
				effVersion = parsed.Version
			}
		}
	}

	if strings.TrimSpace(purlStr) != "" {
		if parsed, err := ParsePURL(purlStr); err == nil {
			if normVendor == "" && parsed.Namespace != "" {
				normVendor = NormalizeIdentifier(parsed.Namespace)
			}
			if normProduct == "" {
				normProduct = NormalizeIdentifier(parsed.Name)
			}
			if effVersion == "" && parsed.Version != "" {
				effVersion = parsed.Version
			}
		}
	}

	return normVendor, normProduct, effVersion
}

// ContainsKeyword reports whether haystack contains keyword (case-insensitive).
// For ASCII alphanumeric keywords, matches require word boundaries on alphanumeric edges
// to avoid false positives such as matching "go" inside "category".
func ContainsKeyword(haystack, keyword string) bool {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	if kw == "" || haystack == "" {
		return false
	}
	text := strings.ToLower(haystack)

	// Determine whether keyword starts/ends with ASCII alphanumeric characters.
	kwRunes := []rune(kw)
	startAlnum := isASCIIAlnum(kwRunes[0])
	endAlnum := isASCIIAlnum(kwRunes[len(kwRunes)-1])

	offset := 0
	for offset <= len(text)-len(kw) {
		idx := strings.Index(text[offset:], kw)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		endPos := pos + len(kw)

		leftOK := true
		if startAlnum && pos > 0 {
			prev := rune(text[pos-1])
			if isASCIIAlnum(prev) {
				leftOK = false
			}
		}

		rightOK := true
		if endAlnum && endPos < len(text) {
			next := rune(text[endPos])
			if isASCIIAlnum(next) {
				rightOK = false
			}
		}

		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func normalizePURLSegment(purlType, val string, isNamespace bool) string {
	s := strings.ToLower(strings.TrimSpace(val))
	if s == "" {
		return ""
	}
	if !isNamespace && purlType == "pypi" {
		// PEP 503: underscores and dots collapse to hyphens in PyPI package names.
		s = strings.ReplaceAll(s, "_", "-")
		s = strings.ReplaceAll(s, ".", "-")
	}
	return s
}

func normalizeCPEValue(v string) string {
	s := strings.TrimSpace(v)
	if s == "" || s == "*" || s == "-" {
		return ""
	}
	return s
}

func unescapeCPE(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			b.WriteByte(s[i])
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		b.WriteByte(s[i])
	}
	if escaped {
		b.WriteByte('\\')
	}
	return b.String()
}

func splitEscaped(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == sep {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}
