package ingest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/ChangChunCheng/secra/internal/domain"
)

func TestExtractCVEIDs(t *testing.T) {
	cves := ExtractCVEIDs(
		"Critical RCE (cve-2026-1001) and CVE-2026-1001 duplicate",
		"台灣路由器漏洞CVE-2025-1234567影響範圍與脆弱性CVE-2024-9999について",
		"Invalid IDs: CVE-2026-123 CVE-2026-12345678 CVE-26-1234",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-0042",
	)
	assert.Equal(t, []string{
		"CVE-2024-9999",
		"CVE-2025-1234567",
		"CVE-2026-0042",
		"CVE-2026-1001",
	}, cves)
}

func TestNormalizeCVEIDs(t *testing.T) {
	t.Run("ExplicitOnly", func(t *testing.T) {
		got := NormalizeCVEIDs(
			[]string{" cve-2026-2002 ", "CVE-2026-1001", "CVE-2026-1001", "not-a-cve"},
			false,
			"Title mentions CVE-2026-9999",
		)
		assert.Equal(t, []string{"CVE-2026-1001", "CVE-2026-2002"}, got)
	})

	t.Run("ExtractFromTextEnabled", func(t *testing.T) {
		got := NormalizeCVEIDs(
			[]string{"cve-2026-2002"},
			true,
			"Advisory covering CVE-2026-1001",
			"See also cve-2026-3003 in summary",
		)
		assert.Equal(t, []string{"CVE-2026-1001", "CVE-2026-2002", "CVE-2026-3003"}, got)
	})

	t.Run("PreCVEEmpty", func(t *testing.T) {
		got := NormalizeCVEIDs(nil, true, "Zero-day advisory without CVE assigned yet")
		assert.Empty(t, got)
	})
}

func TestIsValidCVEID(t *testing.T) {
	assert.True(t, IsValidCVEID("CVE-2026-1234"))
	assert.True(t, IsValidCVEID(" cve-2026-1234567 "))
	assert.False(t, IsValidCVEID("CVE-2026-123"))
	assert.False(t, IsValidCVEID("CVE-2026-12345678"))
	assert.False(t, IsValidCVEID("GHSA-xxxx-yyyy"))
}

func TestNormalizeCWEIDs(t *testing.T) {
	got := NormalizeCWEIDs("cwe-79", "CWE-89", "CWE-79", "invalid", "Weakness: cwe-1234")
	assert.Equal(t, []string{"CWE-1234", "CWE-79", "CWE-89"}, got)
}

func TestSeverityFromCVSS(t *testing.T) {
	assert.Equal(t, domain.SeverityCritical, SeverityFromCVSS(9.8))
	assert.Equal(t, domain.SeverityCritical, SeverityFromCVSS(9.0))
	assert.Equal(t, domain.SeverityHigh, SeverityFromCVSS(7.5))
	assert.Equal(t, domain.SeverityHigh, SeverityFromCVSS(7.0))
	assert.Equal(t, domain.SeverityMedium, SeverityFromCVSS(5.3))
	assert.Equal(t, domain.SeverityMedium, SeverityFromCVSS(4.0))
	assert.Equal(t, domain.SeverityLow, SeverityFromCVSS(3.1))
	assert.Equal(t, domain.SeverityInfo, SeverityFromCVSS(0.0))
	assert.Equal(t, domain.SeverityUnknown, SeverityFromCVSS(-1.0))
}

func TestComputeContentHashStabilityAndSensitivity(t *testing.T) {
	score := 9.8
	added := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	base := IngestAdvisoryInput{
		Region:          "GLOBAL",
		Title:           "Cisco IOS XE RCE",
		Summary:         "Remote code execution via web UI.",
		ContentMarkdown: "## Details\nUpgrade to 17.9.5.",
		SourceURL:       "https://sec.cloudapps.cisco.com/sa-1",
		Severity:        domain.SeverityCritical,
		CVSSScore:       &score,
		CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation:     "Upgrade to 17.9.5",
		Tags:            []string{"rce", "ios-xe"},
		CWEs:            []string{"CWE-78", "CWE-287"},
		CVEIDs:          []string{"CVE-2026-1002", "CVE-2026-1001"},
		AffectedPackages: []AffectedPackageInput{
			{VendorNorm: "Cisco", ProductNorm: "IOS_XE", VersionEnd: "17.9.5", VersionScheme: domain.VersionSchemeSemver},
			{VendorNorm: "Cisco", ProductNorm: "ASA", VersionEnd: "9.18.4", VersionScheme: domain.VersionSchemeVendor},
		},
		References: []ReferenceInput{
			{URL: "https://example.com/b", Label: "Patch", Tags: []string{"Patch", "Vendor"}},
			{URL: "https://example.com/a", Label: "Advisory", Tags: []string{"Advisory"}},
		},
		KEVSignal:  &KEVMetadata{DateAdded: &added, RansomwareUse: true},
		RawPayload: json.RawMessage(`{"b":2,"a":1}`),
	}

	// Reordered equivalent slices & JSON keys must produce identical hash.
	reordered := base
	reordered.Tags = []string{"ios-xe", "rce", "rce"}
	reordered.CWEs = []string{"cwe-287", "CWE-78"}
	reordered.CVEIDs = []string{"cve-2026-1001", "CVE-2026-1002"}
	reordered.AffectedPackages = []AffectedPackageInput{base.AffectedPackages[1], base.AffectedPackages[0]}
	reordered.References = []ReferenceInput{base.References[1], base.References[0]}
	reordered.RawPayload = json.RawMessage(`{"a": 1, "b": 2, "_secra": {"ignored": true}}`)

	h1 := ComputeContentHash(base)
	h2 := ComputeContentHash(reordered)
	assert.Len(t, h1, 64)
	assert.Equal(t, h1, h2, "hash must be invariant to slice and JSON key ordering")

	// Mutating any substantive field must alter the hash.
	mutTitle := base
	mutTitle.Title = "Cisco IOS XE RCE (Updated)"
	assert.NotEqual(t, h1, ComputeContentHash(mutTitle))

	mutCVE := base
	mutCVE.CVEIDs = []string{"CVE-2026-1001"}
	assert.NotEqual(t, h1, ComputeContentHash(mutCVE))

	newScore := 8.8
	mutCVSS := base
	mutCVSS.CVSSScore = &newScore
	assert.NotEqual(t, h1, ComputeContentHash(mutCVSS))

	mutRaw := base
	mutRaw.RawPayload = json.RawMessage(`{"a":1,"b":3}`)
	assert.NotEqual(t, h1, ComputeContentHash(mutRaw))
}
