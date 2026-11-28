package matching

import (
	"fmt"
	"math/big"
	"strings"
	"unicode"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// CompareVersions deterministically compares two version strings under the given VersionScheme.
// It returns -1 if a < b, 0 if a == b, +1 if a > b, or an error if either version is unparseable.
func CompareVersions(a, b string, scheme domain.VersionScheme) (int, error) {
	va := strings.TrimSpace(a)
	vb := strings.TrimSpace(b)
	if isUnparseableVersionSentinel(va) || isUnparseableVersionSentinel(vb) {
		return 0, fmt.Errorf("%w: unparseable version comparison (%q vs %q)", domain.ErrInvalidInput, a, b)
	}

	switch scheme {
	case domain.VersionSchemeSemver:
		sa, okA := parseSemver(va)
		sb, okB := parseSemver(vb)
		if okA && okB {
			return compareSemver(sa, sb), nil
		}
		// Graceful fallback to vendor comparator when an advisory tags a vendor-like version as semver.
		return compareVendorVersions(va, vb)

	case domain.VersionSchemeExact:
		na := normalizeExactVersion(va)
		nb := normalizeExactVersion(vb)
		if na == nb {
			return 0, nil
		}
		if cmp, err := compareVendorVersions(va, vb); err == nil {
			return cmp, nil
		}
		if na < nb {
			return -1, nil
		}
		return 1, nil

	case domain.VersionSchemeVendor:
		return compareVendorVersions(va, vb)

	default:
		// VersionSchemeUnknown / empty: prefer SemVer if both parse strictly as SemVer, else vendor comparator.
		sa, okA := parseSemver(va)
		sb, okB := parseSemver(vb)
		if okA && okB {
			return compareSemver(sa, sb), nil
		}
		return compareVendorVersions(va, vb)
	}
}

// IsVersionInRange evaluates whether assetVersion falls within the affected version range
// declared by pkg.
//
// Return values:
//   - (affected: true,  decisive: true)  -> confirmed_affected
//   - (affected: false, decisive: true)  -> confirmed NOT affected (e.g., patched >= fixed_version or outside bounds)
//   - (affected: true,  decisive: false) -> potential (asset or advisory lacks parseable version bounds)
func IsVersionInRange(assetVersion string, pkg domain.AffectedPackage) (affected bool, decisive bool) {
	ver := strings.TrimSpace(assetVersion)

	start := cleanBound(pkg.VersionStart)
	startInc := pkg.VersionStartInclusive
	end := cleanBound(pkg.VersionEnd)
	endInc := pkg.VersionEndInclusive
	fixed := cleanBound(pkg.FixedVersion)

	// If no explicit range bounds exist, check whether CPE or PURL carries a pinned concrete version.
	pinnedExact := false
	if start == "" && end == "" && fixed == "" {
		if pinned := extractPinnedPackageVersion(pkg); pinned != "" {
			start = pinned
			startInc = true
			end = pinned
			endInc = true
			pinnedExact = true
		}
	}

	// Missing asset version or missing advisory bounds -> potential match (indecisive).
	if isUnparseableVersionSentinel(ver) {
		return true, false
	}
	if start == "" && end == "" && fixed == "" {
		return true, false
	}

	scheme := pkg.VersionScheme
	if !scheme.IsValid() {
		scheme = domain.VersionSchemeUnknown
	}

	// Handle exact single-version matching cleanly.
	if scheme == domain.VersionSchemeExact || pinnedExact {
		if fixed == "" && start != "" && (end == "" || start == end) {
			cmp, err := CompareVersions(ver, start, domain.VersionSchemeExact)
			if err != nil {
				return true, false
			}
			return cmp == 0, true
		}
		if fixed == "" && start == "" && end != "" && endInc {
			cmp, err := CompareVersions(ver, end, domain.VersionSchemeExact)
			if err != nil {
				return true, false
			}
			return cmp == 0, true
		}
	}

	// Evaluate lower bound.
	if start != "" {
		cmp, err := CompareVersions(ver, start, scheme)
		if err != nil {
			return true, false
		}
		if startInc {
			if cmp < 0 {
				return false, true
			}
		} else {
			if cmp <= 0 {
				return false, true
			}
		}
	}

	// Evaluate upper bound.
	if end != "" {
		cmp, err := CompareVersions(ver, end, scheme)
		if err != nil {
			return true, false
		}
		if endInc {
			if cmp > 0 {
				return false, true
			}
		} else {
			if cmp >= 0 {
				return false, true
			}
		}
	}

	// Evaluate fixed version (always strictly < fixed_version; >= fixed_version is patched).
	if fixed != "" {
		cmp, err := CompareVersions(ver, fixed, scheme)
		if err != nil {
			return true, false
		}
		if cmp >= 0 {
			return false, true
		}
	}

	return true, true
}

// DescribeVersionRange formats a human-readable summary of an AffectedPackage's bounds for matched_reason.
func DescribeVersionRange(pkg domain.AffectedPackage) string {
	start := cleanBound(pkg.VersionStart)
	end := cleanBound(pkg.VersionEnd)
	fixed := cleanBound(pkg.FixedVersion)

	if start == "" && end == "" && fixed == "" {
		if pinned := extractPinnedPackageVersion(pkg); pinned != "" {
			return "== " + pinned
		}
		return "unspecified version range"
	}

	var parts []string
	if start != "" {
		op := ">"
		if pkg.VersionStartInclusive {
			op = ">="
		}
		if pkg.VersionScheme == domain.VersionSchemeExact && end == "" && fixed == "" {
			op = "=="
		}
		parts = append(parts, op+" "+start)
	}
	if end != "" {
		op := "<"
		if pkg.VersionEndInclusive {
			op = "<="
		}
		parts = append(parts, op+" "+end)
	}
	if fixed != "" {
		parts = append(parts, "< "+fixed+" (fixed)")
	}
	return strings.Join(parts, ", ")
}

func extractPinnedPackageVersion(pkg domain.AffectedPackage) string {
	if strings.TrimSpace(pkg.CPE) != "" {
		if c, err := ParseCPE(pkg.CPE); err == nil && !isUnparseableVersionSentinel(c.Version) {
			return c.Version
		}
	}
	if strings.TrimSpace(pkg.PURL) != "" {
		if p, err := ParsePURL(pkg.PURL); err == nil && !isUnparseableVersionSentinel(p.Version) {
			return p.Version
		}
	}
	return ""
}

func cleanBound(raw string) string {
	s := strings.TrimSpace(raw)
	if isUnparseableVersionSentinel(s) {
		return ""
	}
	return s
}

func isUnparseableVersionSentinel(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	switch s {
	case "", "*", "-", "any", "all", "unknown", "latest", "n/a", "none", "unspecified":
		return true
	}
	// Require at least one digit for a version string to be orderable.
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return false
		}
	}
	return true
}

func normalizeExactVersion(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if len(s) > 1 && s[0] == 'v' && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	return s
}

// --- SemVer 2.0.0 comparator ---

type semverVersion struct {
	core       []*big.Int
	prerelease []string
}

func parseSemver(raw string) (semverVersion, bool) {
	s := strings.TrimSpace(raw)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	// Strip build metadata (+...).
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return semverVersion{}, false
	}

	var preParts []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr := s[idx+1:]
		s = s[:idx]
		if preStr == "" {
			return semverVersion{}, false
		}
		preParts = strings.Split(preStr, ".")
		for _, p := range preParts {
			if p == "" {
				return semverVersion{}, false
			}
		}
	}

	coreStrs := strings.Split(s, ".")
	if len(coreStrs) == 0 || len(coreStrs) > 4 {
		return semverVersion{}, false
	}
	core := make([]*big.Int, len(coreStrs))
	for i, part := range coreStrs {
		if part == "" || !isAllDigits(part) {
			return semverVersion{}, false
		}
		n, ok := new(big.Int).SetString(part, 10)
		if !ok {
			return semverVersion{}, false
		}
		core[i] = n
	}

	return semverVersion{core: core, prerelease: preParts}, true
}

func compareSemver(a, b semverVersion) int {
	maxCore := len(a.core)
	if len(b.core) > maxCore {
		maxCore = len(b.core)
	}
	zero := big.NewInt(0)
	for i := 0; i < maxCore; i++ {
		va := zero
		if i < len(a.core) {
			va = a.core[i]
		}
		vb := zero
		if i < len(b.core) {
			vb = b.core[i]
		}
		if cmp := va.Cmp(vb); cmp != 0 {
			return cmp
		}
	}

	// Prerelease precedence per SemVer 2.0.0:
	// Absence of prerelease has HIGHER precedence than presence.
	if len(a.prerelease) == 0 && len(b.prerelease) == 0 {
		return 0
	}
	if len(a.prerelease) == 0 {
		return 1
	}
	if len(b.prerelease) == 0 {
		return -1
	}

	minLen := len(a.prerelease)
	if len(b.prerelease) < minLen {
		minLen = len(b.prerelease)
	}
	for i := 0; i < minLen; i++ {
		pa, pb := a.prerelease[i], b.prerelease[i]
		if pa == pb {
			continue
		}
		numA, numB := isAllDigits(pa), isAllDigits(pb)
		switch {
		case numA && numB:
			na, _ := new(big.Int).SetString(pa, 10)
			nb, _ := new(big.Int).SetString(pb, 10)
			if cmp := na.Cmp(nb); cmp != 0 {
				return cmp
			}
		case numA && !numB:
			return -1
		case !numA && numB:
			return 1
		default:
			if pa < pb {
				return -1
			}
			return 1
		}
	}

	if len(a.prerelease) < len(b.prerelease) {
		return -1
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1
	}
	return 0
}

// --- Vendor dotted numeric / alphanumeric version comparator ---

type vendorToken struct {
	isNum bool
	num   *big.Int
	text  string // lowercased
}

type vendorSegment struct {
	tokens []vendorToken
}

type vendorVersion struct {
	base       []vendorSegment // main dotted/parenthesized segments
	revision   []vendorSegment // post-release revision after '-' (e.g. "-1", "-27.el9")
	prerelease []vendorSegment // prerelease segments after '-alpha'/'-beta'/'-rc' or '~'
	hasPre     bool
}

func compareVendorVersions(a, b string) (int, error) {
	va, okA := parseVendorVersion(a)
	vb, okB := parseVendorVersion(b)
	if !okA || !okB {
		return 0, fmt.Errorf("%w: unparseable vendor version (%q vs %q)", domain.ErrInvalidInput, a, b)
	}

	if cmp := compareVendorSegments(va.base, vb.base); cmp != 0 {
		return cmp, nil
	}

	// Prerelease check on base version (when no revision, e.g., 1.2.3-rc1 < 1.2.3).
	if len(va.revision) == 0 && len(vb.revision) == 0 {
		if va.hasPre != vb.hasPre {
			if va.hasPre {
				return -1, nil
			}
			return 1, nil
		}
		if va.hasPre && vb.hasPre {
			return compareVendorSegments(va.prerelease, vb.prerelease), nil
		}
		return 0, nil
	}

	// Compare post-release revisions (e.g. Debian/RPM "3.0.11-1" vs "3.0.11-2").
	if cmp := compareVendorSegments(va.revision, vb.revision); cmp != 0 {
		return cmp, nil
	}

	// Prerelease tilde suffix on revision (e.g. "3.0.11-1~deb12u2" < "3.0.11-1").
	if va.hasPre != vb.hasPre {
		if va.hasPre {
			return -1, nil
		}
		return 1, nil
	}
	if va.hasPre && vb.hasPre {
		return compareVendorSegments(va.prerelease, vb.prerelease), nil
	}
	return 0, nil
}

func parseVendorVersion(raw string) (vendorVersion, bool) {
	s := strings.TrimSpace(raw)
	if isUnparseableVersionSentinel(s) {
		return vendorVersion{}, false
	}
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	// Strip build metadata after '+'.
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}

	var out vendorVersion

	// Split Debian/RPM tilde prerelease suffix first (everything after '~' sorts before empty).
	if idx := strings.IndexByte(s, '~'); idx >= 0 {
		preStr := s[idx+1:]
		s = s[:idx]
		out.hasPre = true
		out.prerelease = splitVendorSegments(preStr)
	}

	// Split hyphen suffix: determine whether it is a prerelease tag (-alpha, -beta, -rc, -pre, -dev)
	// or a post-release revision/package release (-1, -27.el9, -p1, -sp1).
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		basePart := s[:idx]
		tailPart := s[idx+1:]
		if startsWithPrereleaseTag(tailPart) && !out.hasPre {
			out.hasPre = true
			out.prerelease = splitVendorSegments(tailPart)
		} else if tailPart != "" {
			out.revision = splitVendorSegments(tailPart)
		}
		s = basePart
	}

	out.base = splitVendorSegments(s)
	if len(out.base) == 0 {
		return vendorVersion{}, false
	}
	return out, true
}

func splitVendorSegments(s string) []vendorSegment {
	// Split on '.', '(', ')', '_', '-', whitespace.
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '(' || r == ')' || r == '_' || r == '-' || unicode.IsSpace(r)
	})
	segs := make([]vendorSegment, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		toks := tokenizeSegment(p)
		if len(toks) > 0 {
			segs = append(segs, vendorSegment{tokens: toks})
		}
	}
	return segs
}

func tokenizeSegment(s string) []vendorToken {
	var toks []vendorToken
	i := 0
	for i < len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			n, _ := new(big.Int).SetString(s[i:j], 10)
			toks = append(toks, vendorToken{isNum: true, num: n})
			i = j
			continue
		}
		j := i
		for j < len(s) && !(s[j] >= '0' && s[j] <= '9') {
			j++
		}
		toks = append(toks, vendorToken{isNum: false, text: strings.ToLower(s[i:j])})
		i = j
	}
	return toks
}

func compareVendorSegments(a, b []vendorSegment) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		hasA := i < len(a)
		hasB := i < len(b)
		switch {
		case hasA && hasB:
			if cmp := compareSingleSegment(a[i], b[i]); cmp != 0 {
				return cmp
			}
		case hasA && !hasB:
			if isZeroSegment(a[i]) {
				continue
			}
			if isPrereleaseSegment(a[i]) {
				return -1
			}
			return 1
		case !hasA && hasB:
			if isZeroSegment(b[i]) {
				continue
			}
			if isPrereleaseSegment(b[i]) {
				return 1
			}
			return -1
		}
	}
	return 0
}

func compareSingleSegment(a, b vendorSegment) int {
	minLen := len(a.tokens)
	if len(b.tokens) < minLen {
		minLen = len(b.tokens)
	}
	for i := 0; i < minLen; i++ {
		ta, tb := a.tokens[i], b.tokens[i]
		switch {
		case ta.isNum && tb.isNum:
			if cmp := ta.num.Cmp(tb.num); cmp != 0 {
				return cmp
			}
		case !ta.isNum && !tb.isNum:
			if ta.text != tb.text {
				if ta.text < tb.text {
					return -1
				}
				return 1
			}
		case ta.isNum && !tb.isNum:
			return 1
		default:
			return -1
		}
	}

	if len(a.tokens) == len(b.tokens) {
		return 0
	}
	// Example: "17.9.4" vs "17.9.4a" -> post-release letter "a" sorts AFTER "17.9.4".
	// Example: "1.2.3" vs "1.2.3rc1" -> prerelease tag "rc" sorts BEFORE "1.2.3".
	if len(a.tokens) > len(b.tokens) {
		next := a.tokens[minLen]
		if !next.isNum && isPrereleaseWord(next.text) {
			return -1
		}
		return 1
	}
	next := b.tokens[minLen]
	if !next.isNum && isPrereleaseWord(next.text) {
		return 1
	}
	return -1
}

func isZeroSegment(seg vendorSegment) bool {
	if len(seg.tokens) != 1 || !seg.tokens[0].isNum {
		return false
	}
	return seg.tokens[0].num.Sign() == 0
}

func isPrereleaseSegment(seg vendorSegment) bool {
	if len(seg.tokens) == 0 || seg.tokens[0].isNum {
		return false
	}
	return isPrereleaseWord(seg.tokens[0].text)
}

func startsWithPrereleaseTag(tail string) bool {
	lower := strings.ToLower(strings.TrimSpace(tail))
	if lower == "" {
		return false
	}
	// Extract leading alphabetic prefix.
	j := 0
	for j < len(lower) && lower[j] >= 'a' && lower[j] <= 'z' {
		j++
	}
	if j == 0 {
		return false
	}
	return isPrereleaseWord(lower[:j])
}

func isPrereleaseWord(word string) bool {
	switch strings.ToLower(word) {
	case "alpha", "beta", "rc", "pre", "dev", "preview", "snapshot", "nightly", "canary":
		return true
	default:
		return false
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
