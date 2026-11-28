package euvd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

var (
	rangeTokenRegex = regexp.MustCompile(`^(<=|>=|<|>|=)?\s*([^\s,;]+)$`)
	semverLikeRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$`)
)

// euvdRecord models a vulnerability entry returned by the ENISA EUVD API.
type euvdRecord struct {
	ID               string             `json:"id"`
	EnisaUUID        string             `json:"enisaUuid"`
	Title            string             `json:"title"`
	Description      string             `json:"description"`
	DatePublished    string             `json:"datePublished"`
	DateUpdated      string             `json:"dateUpdated"`
	BaseScore        *float64           `json:"baseScore"`
	BaseScoreVersion string             `json:"baseScoreVersion"`
	BaseScoreVector  string             `json:"baseScoreVector"`
	References       flexibleStringList `json:"references"`
	Aliases          flexibleStringList `json:"aliases"`
	Assigner         string             `json:"assigner"`
	EPSS             *float64           `json:"epss"`
	Exploited        bool               `json:"exploited"`
	ExploitedSince   string             `json:"exploitedSince"`
	EnisaIDProduct   []euvdProductEntry `json:"enisaIdProduct"`
	EnisaIDVendor    []euvdVendorEntry  `json:"enisaIdVendor"`
}

type euvdProductEntry struct {
	ID             string `json:"id"`
	ProductVersion string `json:"product_version"`
	Product        struct {
		Name string `json:"name"`
	} `json:"product"`
}

type euvdVendorEntry struct {
	ID     string `json:"id"`
	Vendor struct {
		Name string `json:"name"`
	} `json:"vendor"`
}

// flexibleStringList unmarshals EUVD fields that may be either a newline/whitespace-separated string
// or a JSON array of strings.
type flexibleStringList []string

func (f *flexibleStringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = nil
		return nil
	}

	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*f = splitNonEmptyLines(single)
		return nil
	}

	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		var out []string
		for _, item := range arr {
			out = append(out, splitNonEmptyLines(item)...)
		}
		*f = out
		return nil
	}

	return fmt.Errorf("expected string or []string, got %s", trimmed)
}

func splitNonEmptyLines(s string) []string {
	lines := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	})
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		v := strings.TrimSpace(line)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func normalizeRecord(raw json.RawMessage, webBaseURL string) (collector.NormalizedAdvisory, bool, error) {
	var rec euvdRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return collector.NormalizedAdvisory{}, false, err
	}

	externalID := strings.TrimSpace(rec.ID)
	if externalID == "" {
		externalID = strings.TrimSpace(rec.EnisaUUID)
	}
	if externalID == "" {
		return collector.NormalizedAdvisory{}, false, nil
	}

	publishedAt, _ := parseEUVDTime(rec.DatePublished)
	updatedAt, _ := parseEUVDTime(rec.DateUpdated)
	if updatedAt.IsZero() {
		updatedAt = publishedAt
	}
	if publishedAt.IsZero() {
		publishedAt = updatedAt
	}

	cveIDs, otherAliases := extractAliases(rec.Aliases)
	cwes := ingest.NormalizeCWEIDs(rec.Description)

	var cvssScore *float64
	severity := string(domain.SeverityUnknown)
	if rec.BaseScore != nil {
		s := *rec.BaseScore
		if s >= 0 && s <= 10.0 {
			cvssScore = &s
			severity = string(ingest.SeverityFromCVSS(s))
		}
	}

	var epssScore *float64
	if rec.EPSS != nil {
		v := *rec.EPSS
		if v > 1.0 && v <= 100.0 {
			v = v / 100.0
		}
		if v >= 0 && v <= 1.0 {
			epssScore = &v
		}
	}

	isExploited := rec.Exploited || strings.TrimSpace(rec.ExploitedSince) != ""
	tags := buildTags(otherAliases, rec.Assigner, isExploited)

	affected := extractAffectedPackages(rec.EnisaIDVendor, rec.EnisaIDProduct)
	refs := extractReferences(rec.References, webBaseURL, externalID)
	sourceURL := fmt.Sprintf("%s/vulnerability/%s", strings.TrimRight(webBaseURL, "/"), url.PathEscape(externalID))

	description := strings.TrimSpace(rec.Description)
	title := buildTitle(rec.Title, externalID, description, rec.EnisaIDVendor, rec.EnisaIDProduct)
	summary := truncateSummary(description, 500)
	if summary == "" {
		summary = title
	}
	markdown := buildMarkdown(rec, externalID, cveIDs, otherAliases, isExploited, affected, refs, sourceURL)

	rawCopy := make(json.RawMessage, len(raw))
	copy(rawCopy, raw)

	adv := collector.NormalizedAdvisory{
		ExternalID:       externalID,
		Region:           "EU",
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  markdown,
		SourceURL:        sourceURL,
		Severity:         severity,
		CVSSScore:        cvssScore,
		CVSSVector:       strings.TrimSpace(rec.BaseScoreVector),
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		ExtractCVEs:      false,
		AffectedPackages: affected,
		References:       refs,
		EPSSScore:        epssScore,
		PublishedAt:      publishedAt,
		UpdatedAt:        updatedAt,
		RawPayload:       rawCopy,
	}

	return adv, true, nil
}

func extractAliases(aliases []string) (cveIDs []string, otherAliases []string) {
	cveSet := make(map[string]struct{})
	otherSet := make(map[string]struct{})

	for _, entry := range aliases {
		for _, tok := range strings.Fields(entry) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if ingest.IsValidCVEID(tok) {
				cveSet[strings.ToUpper(tok)] = struct{}{}
				continue
			}
			// Check for embedded CVE IDs inside an alias token.
			if extracted := ingest.ExtractCVEIDs(tok); len(extracted) > 0 {
				for _, c := range extracted {
					cveSet[c] = struct{}{}
				}
				continue
			}
			otherSet[tok] = struct{}{}
		}
	}

	if len(cveSet) > 0 {
		cveIDs = make([]string, 0, len(cveSet))
		for id := range cveSet {
			cveIDs = append(cveIDs, id)
		}
		sort.Strings(cveIDs)
	}

	if len(otherSet) > 0 {
		otherAliases = make([]string, 0, len(otherSet))
		for a := range otherSet {
			otherAliases = append(otherAliases, a)
		}
		sort.Strings(otherAliases)
	}

	return cveIDs, otherAliases
}

func buildTags(otherAliases []string, assigner string, exploited bool) []string {
	var tags []string
	if exploited {
		tags = append(tags, "exploited")
	}
	if a := strings.TrimSpace(assigner); a != "" {
		tags = append(tags, "assigner:"+strings.ToLower(a))
	}
	for _, alias := range otherAliases {
		tags = append(tags, alias)
	}
	return ingest.NormalizeTags(tags)
}

func extractAffectedPackages(vendors []euvdVendorEntry, products []euvdProductEntry) []collector.NormalizedAffectedPackage {
	vendorNames := make([]string, 0, len(vendors))
	for _, v := range vendors {
		name := normalizeName(v.Vendor.Name)
		if name != "" {
			vendorNames = append(vendorNames, name)
		}
	}

	if len(products) == 0 && len(vendorNames) == 0 {
		return nil
	}

	var pkgs []collector.NormalizedAffectedPackage
	seen := make(map[string]struct{})

	for idx, p := range products {
		prodName := normalizeName(p.Product.Name)
		vendorName := ""
		if len(vendorNames) == 1 {
			vendorName = vendorNames[0]
		} else if idx < len(vendorNames) {
			vendorName = vendorNames[idx]
		} else if len(vendorNames) > 0 {
			vendorName = vendorNames[0]
		}

		if prodName == "" && vendorName == "" {
			continue
		}

		pkg := collector.NormalizedAffectedPackage{
			VendorNorm:    vendorName,
			ProductNorm:   prodName,
			VersionScheme: domain.VersionSchemeUnknown,
		}
		applyVersionExpression(&pkg, p.ProductVersion)

		key := fmt.Sprintf("%s|%s|%s|%t|%s|%t|%s",
			pkg.VendorNorm, pkg.ProductNorm,
			pkg.VersionStart, pkg.VersionStartInclusive,
			pkg.VersionEnd, pkg.VersionEndInclusive,
			pkg.FixedVersion,
		)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		pkgs = append(pkgs, pkg)
	}

	if len(pkgs) == 0 && len(vendorNames) > 0 {
		for _, v := range vendorNames {
			if _, dup := seen[v]; dup {
				continue
			}
			seen[v] = struct{}{}
			pkgs = append(pkgs, collector.NormalizedAffectedPackage{
				VendorNorm:    v,
				VersionScheme: domain.VersionSchemeUnknown,
			})
		}
	}

	return pkgs
}

func applyVersionExpression(pkg *collector.NormalizedAffectedPackage, raw string) {
	expr := strings.TrimSpace(raw)
	lower := strings.ToLower(expr)
	if expr == "" || lower == "n/a" || lower == "unspecified" || lower == "unknown" || lower == "all" || lower == "*" {
		pkg.VersionScheme = domain.VersionSchemeUnknown
		return
	}

	// Support comma-separated range expressions like ">= 1.0.0, < 1.4.2".
	parts := strings.Split(expr, ",")
	hasRange := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		m := rangeTokenRegex.FindStringSubmatch(part)
		if len(m) != 3 {
			continue
		}
		op, ver := m[1], strings.TrimSpace(m[2])
		if ver == "" {
			continue
		}
		switch op {
		case "<":
			pkg.VersionEnd = ver
			pkg.VersionEndInclusive = false
			pkg.FixedVersion = ver
			hasRange = true
		case "<=":
			pkg.VersionEnd = ver
			pkg.VersionEndInclusive = true
			hasRange = true
		case ">":
			pkg.VersionStart = ver
			pkg.VersionStartInclusive = false
			hasRange = true
		case ">=":
			pkg.VersionStart = ver
			pkg.VersionStartInclusive = true
			hasRange = true
		case "=":
			pkg.VersionStart = ver
			pkg.VersionStartInclusive = true
			pkg.VersionEnd = ver
			pkg.VersionEndInclusive = true
			pkg.VersionScheme = domain.VersionSchemeExact
			return
		}
	}

	if hasRange {
		if semverLikeRegex.MatchString(pkg.VersionEnd) || semverLikeRegex.MatchString(pkg.VersionStart) {
			pkg.VersionScheme = domain.VersionSchemeSemver
		} else {
			pkg.VersionScheme = domain.VersionSchemeVendor
		}
		return
	}

	// Treat a clean single version token as an exact version match.
	if !strings.ContainsAny(expr, " \t") {
		pkg.VersionStart = expr
		pkg.VersionStartInclusive = true
		pkg.VersionEnd = expr
		pkg.VersionEndInclusive = true
		pkg.VersionScheme = domain.VersionSchemeExact
	}
}

func extractReferences(rawRefs []string, webBaseURL, externalID string) []collector.NormalizedReference {
	seen := make(map[string]struct{})
	var refs []collector.NormalizedReference

	addRef := func(u, refType, label string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return
		}
		if _, dup := seen[u]; dup {
			return
		}
		seen[u] = struct{}{}
		refs = append(refs, collector.NormalizedReference{
			URL:     u,
			RefType: refType,
			Label:   label,
		})
	}

	for _, entry := range rawRefs {
		for _, tok := range strings.Fields(entry) {
			addRef(tok, classifyReferenceType(tok), "")
		}
	}

	canonicalURL := fmt.Sprintf("%s/vulnerability/%s", strings.TrimRight(webBaseURL, "/"), url.PathEscape(externalID))
	addRef(canonicalURL, "advisory", "ENISA EUVD "+externalID)

	return refs
}

func classifyReferenceType(rawURL string) string {
	lower := strings.ToLower(rawURL)
	switch {
	case strings.Contains(lower, "nvd.nist.gov"), strings.Contains(lower, "cve.org"):
		return "cve"
	case strings.Contains(lower, "github.com") && strings.Contains(lower, "/advisories/"):
		return "advisory"
	case strings.Contains(lower, "advisory"), strings.Contains(lower, "security"):
		return "advisory"
	default:
		return "reference"
	}
}

func buildTitle(explicitTitle, externalID, description string, vendors []euvdVendorEntry, products []euvdProductEntry) string {
	if t := strings.TrimSpace(explicitTitle); t != "" {
		return t
	}

	var parts []string
	if len(vendors) > 0 {
		if v := strings.TrimSpace(vendors[0].Vendor.Name); v != "" && !strings.EqualFold(v, "n/a") {
			parts = append(parts, v)
		}
	}
	if len(products) > 0 {
		if p := strings.TrimSpace(products[0].Product.Name); p != "" && !strings.EqualFold(p, "n/a") {
			parts = append(parts, p)
		}
	}

	if len(parts) > 0 {
		return fmt.Sprintf("%s: %s vulnerability", externalID, strings.Join(parts, " "))
	}

	if description != "" {
		firstLine := firstSentence(description, 120)
		return fmt.Sprintf("%s: %s", externalID, firstLine)
	}
	return externalID
}

func buildMarkdown(
	rec euvdRecord,
	externalID string,
	cveIDs []string,
	otherAliases []string,
	isExploited bool,
	affected []collector.NormalizedAffectedPackage,
	refs []collector.NormalizedReference,
	sourceURL string,
) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# %s\n\n", externalID)

	if isExploited {
		if since := strings.TrimSpace(rec.ExploitedSince); since != "" {
			fmt.Fprintf(&b, "> **Active Exploitation Reported** (since %s)\n\n", since)
		} else {
			b.WriteString("> **Active Exploitation Reported**\n\n")
		}
	}

	if desc := strings.TrimSpace(rec.Description); desc != "" {
		b.WriteString("## Description\n\n")
		b.WriteString(desc)
		b.WriteString("\n\n")
	}

	b.WriteString("## Metadata\n\n")
	fmt.Fprintf(&b, "- **EUVD ID**: %s\n", externalID)
	if len(cveIDs) > 0 {
		fmt.Fprintf(&b, "- **CVEs**: %s\n", strings.Join(cveIDs, ", "))
	} else {
		b.WriteString("- **CVEs**: None assigned (Pre-CVE Advisory)\n")
	}
	if len(otherAliases) > 0 {
		fmt.Fprintf(&b, "- **Aliases**: %s\n", strings.Join(otherAliases, ", "))
	}
	if rec.BaseScore != nil {
		if ver := strings.TrimSpace(rec.BaseScoreVersion); ver != "" {
			fmt.Fprintf(&b, "- **CVSS v%s Score**: %.1f (%s)\n", ver, *rec.BaseScore, ingest.SeverityFromCVSS(*rec.BaseScore))
		} else {
			fmt.Fprintf(&b, "- **CVSS Score**: %.1f (%s)\n", *rec.BaseScore, ingest.SeverityFromCVSS(*rec.BaseScore))
		}
	}
	if vec := strings.TrimSpace(rec.BaseScoreVector); vec != "" {
		fmt.Fprintf(&b, "- **CVSS Vector**: `%s`\n", vec)
	}
	if rec.EPSS != nil {
		epss := *rec.EPSS
		if epss > 1.0 && epss <= 100.0 {
			epss /= 100.0
		}
		fmt.Fprintf(&b, "- **EPSS**: %.2f%%\n", epss*100)
	}
	if assigner := strings.TrimSpace(rec.Assigner); assigner != "" {
		fmt.Fprintf(&b, "- **Assigner**: %s\n", assigner)
	}
	fmt.Fprintf(&b, "- **Source**: %s\n", sourceURL)

	if len(affected) > 0 {
		b.WriteString("\n## Affected Products\n\n")
		for _, p := range affected {
			label := strings.TrimSpace(strings.Join([]string{p.VendorNorm, p.ProductNorm}, " "))
			if label == "" {
				continue
			}
			versionDesc := formatVersionRange(p)
			if versionDesc != "" {
				fmt.Fprintf(&b, "- **%s** (%s)\n", label, versionDesc)
			} else {
				fmt.Fprintf(&b, "- **%s**\n", label)
			}
		}
	}

	if len(refs) > 0 {
		b.WriteString("\n## References\n\n")
		for _, r := range refs {
			if r.Label != "" {
				fmt.Fprintf(&b, "- [%s](%s)\n", r.Label, r.URL)
			} else {
				fmt.Fprintf(&b, "- %s\n", r.URL)
			}
		}
	}

	return strings.TrimSpace(b.String())
}

func formatVersionRange(p collector.NormalizedAffectedPackage) string {
	var parts []string
	if p.VersionStart != "" && p.VersionEnd != "" && p.VersionStart == p.VersionEnd && p.VersionStartInclusive && p.VersionEndInclusive {
		return "= " + p.VersionStart
	}
	if p.VersionStart != "" {
		op := ">"
		if p.VersionStartInclusive {
			op = ">="
		}
		parts = append(parts, op+" "+p.VersionStart)
	}
	if p.VersionEnd != "" {
		op := "<"
		if p.VersionEndInclusive {
			op = "<="
		}
		parts = append(parts, op+" "+p.VersionEnd)
	}
	return strings.Join(parts, ", ")
}

func parseEUVDTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"Jan 2, 2006, 3:04:05 PM",
		"January 2, 2006, 3:04:05 PM",
		"Jan 2, 2006 3:04:05 PM",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func normalizeName(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || v == "n/a" || v == "unknown" || v == "unspecified" {
		return ""
	}
	return v
}

func truncateSummary(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

func firstSentence(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, ".\n"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return truncateSummary(s, maxRunes)
}
