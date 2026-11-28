package nvd

import (
	"regexp"
	"strings"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
)

var semverLikeRegex = regexp.MustCompile(`^v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$`)

// parseCPE23 extracts normalized vendor, product, and optional concrete version from a CPE 2.3 URI.
// Format: cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:<edition>:<lang>:<sw_ed>:<target_sw>:<target_hw>:<other>
func parseCPE23(criteria string) (vendorNorm, productNorm, exactVersion string, ok bool) {
	trimmed := strings.TrimSpace(criteria)
	if !strings.HasPrefix(strings.ToLower(trimmed), "cpe:2.3:") {
		return "", "", "", false
	}

	fields := splitCPE23Fields(trimmed)
	if len(fields) < 6 {
		return "", "", "", false
	}

	vendor := unescapeCPEComponent(fields[3])
	product := unescapeCPEComponent(fields[4])
	version := unescapeCPEComponent(fields[5])

	if isCPEWildcard(vendor) {
		vendor = ""
	}
	if isCPEWildcard(product) {
		product = ""
	}
	if isCPEWildcard(version) {
		version = ""
	}

	if vendor == "" && product == "" {
		return "", "", "", false
	}

	return strings.ToLower(vendor), strings.ToLower(product), version, true
}

// splitCPE23Fields splits a CPE 2.3 string on unescaped ':' characters.
func splitCPE23Fields(s string) []string {
	var fields []string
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
		if ch == ':' {
			fields = append(fields, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	fields = append(fields, cur.String())
	return fields
}

// unescapeCPEComponent unescapes backslash-escaped characters in a CPE 2.3 attribute value.
func unescapeCPEComponent(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, `\`) {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
			out.WriteByte(raw[i])
			continue
		}
		out.WriteByte(raw[i])
	}
	return strings.TrimSpace(out.String())
}

func isCPEWildcard(v string) bool {
	return v == "" || v == "*" || v == "-"
}

func buildAffectedPackageFromCPEMatch(m nvdCPEMatch) (collector.NormalizedAffectedPackage, bool) {
	if !m.Vulnerable {
		return collector.NormalizedAffectedPackage{}, false
	}
	criteria := strings.TrimSpace(m.Criteria)
	if criteria == "" {
		return collector.NormalizedAffectedPackage{}, false
	}

	vendorNorm, productNorm, exactVer, ok := parseCPE23(criteria)
	if !ok {
		return collector.NormalizedAffectedPackage{}, false
	}

	pkg := collector.NormalizedAffectedPackage{
		VendorNorm:  vendorNorm,
		ProductNorm: productNorm,
		CPE:         criteria,
	}

	startInc := strings.TrimSpace(m.VersionStartIncluding)
	startExc := strings.TrimSpace(m.VersionStartExcluding)
	endInc := strings.TrimSpace(m.VersionEndIncluding)
	endExc := strings.TrimSpace(m.VersionEndExcluding)

	hasRange := false
	if startInc != "" {
		pkg.VersionStart = startInc
		pkg.VersionStartInclusive = true
		hasRange = true
	} else if startExc != "" {
		pkg.VersionStart = startExc
		pkg.VersionStartInclusive = false
		hasRange = true
	}

	if endInc != "" {
		pkg.VersionEnd = endInc
		pkg.VersionEndInclusive = true
		hasRange = true
	} else if endExc != "" {
		pkg.VersionEnd = endExc
		pkg.VersionEndInclusive = false
		hasRange = true
	}

	switch {
	case hasRange:
		pkg.VersionScheme = detectVersionScheme(pkg.VersionStart, pkg.VersionEnd)
	case exactVer != "":
		pkg.VersionStart = exactVer
		pkg.VersionStartInclusive = true
		pkg.VersionEnd = exactVer
		pkg.VersionEndInclusive = true
		pkg.VersionScheme = domain.VersionSchemeExact
	default:
		pkg.VersionScheme = domain.VersionSchemeUnknown
	}

	return pkg, true
}

func detectVersionScheme(versions ...string) domain.VersionScheme {
	sawNonEmpty := false
	allSemver := true
	for _, v := range versions {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		sawNonEmpty = true
		if !semverLikeRegex.MatchString(v) {
			allSemver = false
		}
	}
	if !sawNonEmpty {
		return domain.VersionSchemeUnknown
	}
	if allSemver {
		return domain.VersionSchemeSemver
	}
	return domain.VersionSchemeVendor
}
