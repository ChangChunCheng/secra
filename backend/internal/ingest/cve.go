package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/ChangChunCheng/secra/internal/domain"
)

var (
	// cveIDRegex matches standard CVE identifiers (CVE-YYYY-NNNN through 7 digits).
	cveIDRegex = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	// strictCVEIDRegex validates a standalone normalized CVE ID.
	strictCVEIDRegex = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	// cweIDRegex matches standard CWE identifiers (CWE-NNN).
	cweIDRegex = regexp.MustCompile(`(?i)\bCWE-\d{1,5}\b`)
)

// IsValidCVEID returns true if s is a valid CVE identifier after trimming and uppercasing.
func IsValidCVEID(s string) bool {
	return strictCVEIDRegex.MatchString(strings.ToUpper(strings.TrimSpace(s)))
}

// ExtractCVEIDs extracts all unique CVE IDs from the provided text inputs,
// uppercased and sorted in deterministic ascending order.
func ExtractCVEIDs(texts ...string) []string {
	seen := make(map[string]struct{})
	for _, txt := range texts {
		if txt == "" {
			continue
		}
		for _, m := range cveIDRegex.FindAllString(txt, -1) {
			norm := strings.ToUpper(m)
			seen[norm] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

// NormalizeCVEIDs normalizes explicit CVE IDs and optionally extracts additional CVE IDs
// from free-form text (title, summary, content), returning a deduplicated, uppercased, sorted slice.
func NormalizeCVEIDs(explicit []string, extractFromText bool, texts ...string) []string {
	seen := make(map[string]struct{})
	for _, raw := range explicit {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		if strictCVEIDRegex.MatchString(norm) {
			seen[norm] = struct{}{}
			continue
		}
		// Allow embedded CVE strings in explicit entries if formatted with surrounding text.
		for _, m := range cveIDRegex.FindAllString(norm, -1) {
			seen[strings.ToUpper(m)] = struct{}{}
		}
	}
	if extractFromText {
		for _, id := range ExtractCVEIDs(texts...) {
			seen[id] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

// NormalizeCWEIDs extracts and normalizes unique CWE identifiers (e.g. "CWE-79"), sorted ascending.
func NormalizeCWEIDs(inputs ...string) []string {
	seen := make(map[string]struct{})
	for _, raw := range inputs {
		for _, m := range cweIDRegex.FindAllString(strings.TrimSpace(raw), -1) {
			seen[strings.ToUpper(m)] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

// SeverityFromCVSS maps a CVSS v3.x numeric base score (0.0–10.0) to a canonical domain.Severity.
func SeverityFromCVSS(score float64) domain.Severity {
	switch {
	case score >= 9.0:
		return domain.SeverityCritical
	case score >= 7.0:
		return domain.SeverityHigh
	case score >= 4.0:
		return domain.SeverityMedium
	case score > 0.0:
		return domain.SeverityLow
	case score == 0.0:
		return domain.SeverityInfo
	default:
		return domain.SeverityUnknown
	}
}

// NormalizeTags trims, deduplicates, and sorts tags deterministically.
func NormalizeTags(tags []string) []string {
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t != "" {
			seen[t] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

// ComputeContentHash computes a deterministic SHA-256 hex digest over all normalized
// content fields of an IngestAdvisoryInput so re-ingesting identical data is a no-op.
func ComputeContentHash(input IngestAdvisoryInput) string {
	cveIDs := NormalizeCVEIDs(input.CVEIDs, input.ExtractCVEsFromText, input.Title, input.Summary, input.ContentMarkdown)
	cwes := NormalizeCWEIDs(input.CWEs...)
	tags := NormalizeTags(input.Tags)

	severity := input.Severity
	if !severity.IsValid() {
		if input.CVSSScore != nil {
			severity = SeverityFromCVSS(*input.CVSSScore)
		} else {
			severity = domain.SeverityUnknown
		}
	}

	var cvssNorm *float64
	if input.CVSSScore != nil {
		v := math.Round(*input.CVSSScore*10) / 10
		cvssNorm = &v
	}

	pkgs := normalizeAffectedPackageInputs(input.AffectedPackages)
	refs := normalizeReferenceInputs(input.References)
	rawCanon := canonicalizeJSON(input.RawPayload)

	var kevCanon *struct {
		DateAdded      string `json:"date_added,omitempty"`
		DueDate        string `json:"due_date,omitempty"`
		RansomwareUse  bool   `json:"ransomware_use,omitempty"`
		RequiredAction string `json:"required_action,omitempty"`
		Notes          string `json:"notes,omitempty"`
	}
	if input.KEVSignal != nil {
		kevCanon = &struct {
			DateAdded      string `json:"date_added,omitempty"`
			DueDate        string `json:"due_date,omitempty"`
			RansomwareUse  bool   `json:"ransomware_use,omitempty"`
			RequiredAction string `json:"required_action,omitempty"`
			Notes          string `json:"notes,omitempty"`
		}{
			RansomwareUse:  input.KEVSignal.RansomwareUse,
			RequiredAction: strings.TrimSpace(input.KEVSignal.RequiredAction),
			Notes:          strings.TrimSpace(input.KEVSignal.Notes),
		}
		if input.KEVSignal.DateAdded != nil {
			kevCanon.DateAdded = input.KEVSignal.DateAdded.UTC().Format("2006-01-02T15:04:05Z")
		}
		if input.KEVSignal.DueDate != nil {
			kevCanon.DueDate = input.KEVSignal.DueDate.UTC().Format("2006-01-02T15:04:05Z")
		}
	}

	payload := struct {
		Region           string                 `json:"region"`
		Title            string                 `json:"title"`
		Summary          string                 `json:"summary"`
		ContentMarkdown  string                 `json:"content_markdown"`
		SourceURL        string                 `json:"source_url"`
		Severity         domain.Severity        `json:"severity"`
		CVSSScore        *float64               `json:"cvss_score,omitempty"`
		CVSSVector       string                 `json:"cvss_vector"`
		Remediation      string                 `json:"remediation"`
		Tags             []string               `json:"tags"`
		CWEs             []string               `json:"cwes"`
		CVEIDs           []string               `json:"cve_ids"`
		AffectedPackages []AffectedPackageInput `json:"affected_packages"`
		References       []ReferenceInput       `json:"references"`
		KEVSignal        any                    `json:"kev_signal,omitempty"`
		EPSSScore        *float64               `json:"epss_score,omitempty"`
		EPSSPercentile   *float64               `json:"epss_percentile,omitempty"`
		RawPayload       string                 `json:"raw_payload"`
	}{
		Region:           strings.ToUpper(strings.TrimSpace(input.Region)),
		Title:            strings.TrimSpace(input.Title),
		Summary:          strings.TrimSpace(input.Summary),
		ContentMarkdown:  strings.TrimSpace(input.ContentMarkdown),
		SourceURL:        strings.TrimSpace(input.SourceURL),
		Severity:         severity,
		CVSSScore:        cvssNorm,
		CVSSVector:       strings.TrimSpace(input.CVSSVector),
		Remediation:      strings.TrimSpace(input.Remediation),
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		AffectedPackages: pkgs,
		References:       refs,
		KEVSignal:        kevCanon,
		EPSSScore:        input.EPSSScore,
		EPSSPercentile:   input.EPSSPercentile,
		RawPayload:       rawCanon,
	}

	b, err := json.Marshal(payload)
	if err != nil {
		// Fallback should never happen for this struct, but handle deterministically.
		b = []byte(fmt.Sprintf("%s|%s|%s|%v", payload.Title, payload.Summary, payload.ContentMarkdown, payload.CVEIDs))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func normalizeAffectedPackageInputs(in []AffectedPackageInput) []AffectedPackageInput {
	if len(in) == 0 {
		return []AffectedPackageInput{}
	}
	out := make([]AffectedPackageInput, 0, len(in))
	for _, p := range in {
		scheme := p.VersionScheme
		if !scheme.IsValid() {
			scheme = domain.VersionSchemeUnknown
		}
		out = append(out, AffectedPackageInput{
			VendorNorm:            strings.ToLower(strings.TrimSpace(p.VendorNorm)),
			ProductNorm:           strings.ToLower(strings.TrimSpace(p.ProductNorm)),
			CPE:                   strings.TrimSpace(p.CPE),
			PURL:                  strings.TrimSpace(p.PURL),
			Ecosystem:             strings.ToLower(strings.TrimSpace(p.Ecosystem)),
			VersionScheme:         scheme,
			VersionStart:          strings.TrimSpace(p.VersionStart),
			VersionStartInclusive: p.VersionStartInclusive,
			VersionEnd:            strings.TrimSpace(p.VersionEnd),
			VersionEndInclusive:   p.VersionEndInclusive,
			FixedVersion:          strings.TrimSpace(p.FixedVersion),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.VendorNorm != b.VendorNorm {
			return a.VendorNorm < b.VendorNorm
		}
		if a.ProductNorm != b.ProductNorm {
			return a.ProductNorm < b.ProductNorm
		}
		if a.CPE != b.CPE {
			return a.CPE < b.CPE
		}
		if a.PURL != b.PURL {
			return a.PURL < b.PURL
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.VersionScheme != b.VersionScheme {
			return a.VersionScheme < b.VersionScheme
		}
		if a.VersionStart != b.VersionStart {
			return a.VersionStart < b.VersionStart
		}
		if a.VersionEnd != b.VersionEnd {
			return a.VersionEnd < b.VersionEnd
		}
		return a.FixedVersion < b.FixedVersion
	})
	return out
}

func normalizeReferenceInputs(in []ReferenceInput) []ReferenceInput {
	if len(in) == 0 {
		return []ReferenceInput{}
	}
	out := make([]ReferenceInput, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, r := range in {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		item := ReferenceInput{
			URL:     u,
			RefType: strings.TrimSpace(r.RefType),
			Label:   strings.TrimSpace(r.Label),
			Tags:    NormalizeTags(r.Tags),
		}
		key := item.URL + "|" + item.RefType + "|" + item.Label + "|" + strings.Join(item.Tags, ",")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		if out[i].RefType != out[j].RefType {
			return out[i].RefType < out[j].RefType
		}
		return out[i].Label < out[j].Label
	})
	return out
}

func canonicalizeJSON(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "{}"
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return trimmed
	}
	// Strip internal _secra envelope if caller passed a previously stored raw payload back in.
	if m, ok := parsed.(map[string]any); ok {
		delete(m, "_secra")
	}
	b, err := json.Marshal(parsed)
	if err != nil {
		return trimmed
	}
	return string(b)
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
