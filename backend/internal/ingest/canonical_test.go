package ingest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/domain"
)

func floatPtr(v float64) *float64 { return &v }
func timePtr(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}

func TestComputeCanonicalState_PriorityHierarchy(t *testing.T) {
	ciscoID := uuid.New()
	nvdID := uuid.New()
	twcertID := uuid.New()
	manualID := uuid.New()

	t1 := time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 1, 11, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC)

	advisories := []*domain.Advisory{
		{
			ID:             uuid.New(),
			SourceID:       manualID,
			SourceSlug:     "manual",
			SourcePriority: 40,
			Title:          "Manual title",
			Summary:        "Manual summary",
			Severity:       domain.SeverityLow,
			CVSSScore:      floatPtr(3.5),
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(t3),
			UpdatedAt:      t3,
		},
		{
			ID:             uuid.New(),
			SourceID:       twcertID,
			SourceSlug:     "twcert",
			SourcePriority: 30,
			Title:          "TWCERT title",
			Summary:        "TWCERT summary",
			Severity:       domain.SeverityHigh,
			CVSSScore:      floatPtr(7.5),
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(t2),
			UpdatedAt:      t2,
			Tags:           []string{"CWE-78"},
		},
		{
			ID:             uuid.New(),
			SourceID:       nvdID,
			SourceSlug:     "nvd",
			SourcePriority: 20,
			Title:          "NVD Canonical Title",
			Summary:        "NVD Canonical Summary",
			Severity:       domain.SeverityHigh,
			CVSSScore:      floatPtr(8.8),
			CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(t1),
			UpdatedAt:      t2,
			RawPayload:     json.RawMessage(`{"_secra":{"cwes":["CWE-287"]}}`),
		},
		{
			ID:             uuid.New(),
			SourceID:       ciscoID,
			SourceSlug:     "cisco",
			SourcePriority: 10,
			Title:          "Cisco PSIRT Title",
			Summary:        "Cisco PSIRT Summary",
			Severity:       domain.SeverityCritical,
			CVSSScore:      floatPtr(9.8),
			CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(t2),
			UpdatedAt:      t2,
		},
	}

	vuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-1001",
		CanonicalSeverity: domain.SeverityUnknown,
	}

	res := ComputeCanonicalState(vuln, advisories)
	assert.True(t, res.Changed)
	assert.True(t, res.SeverityChanged)
	assert.False(t, res.KEVAdded)

	// Vendor (rank 10) beats NVD (20), CERT (30), and Manual (40).
	assert.Equal(t, domain.SeverityCritical, vuln.CanonicalSeverity)
	require.NotNil(t, vuln.CanonicalCVSSScore)
	assert.InDelta(t, 9.8, *vuln.CanonicalCVSSScore, 0.001)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vuln.CanonicalCVSSVector)
	require.NotNil(t, vuln.CanonicalScoreSourceID)
	assert.Equal(t, ciscoID, *vuln.CanonicalScoreSourceID)
	assert.Equal(t, "cisco", vuln.CanonicalScoreSourceSlug)

	// NVD preferred for canonical Title/Summary.
	assert.Equal(t, "NVD Canonical Title", vuln.Title)
	assert.Equal(t, "NVD Canonical Summary", vuln.Summary)

	// Earliest published_at and latest modified_at across sources.
	require.NotNil(t, vuln.PublishedAt)
	assert.True(t, vuln.PublishedAt.Equal(t1))
	require.NotNil(t, vuln.ModifiedAt)
	assert.True(t, vuln.ModifiedAt.Equal(t3))

	// Merged CWEs from both NVD metadata and TWCERT tags.
	assert.Equal(t, []string{"CWE-287", "CWE-78"}, vuln.CWEs)
}

func TestComputeCanonicalState_TieBreakAndPendingIgnored(t *testing.T) {
	vendorA := uuid.New()
	vendorB := uuid.New()
	earlier := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	later := time.Date(2026, 2, 2, 10, 0, 0, 0, time.UTC)

	vuln := &domain.Vulnerability{ID: uuid.New(), CVEID: "CVE-2026-2001", CanonicalSeverity: domain.SeverityUnknown}
	res := ComputeCanonicalState(vuln, []*domain.Advisory{
		{
			ID:             uuid.New(),
			SourceID:       vendorA,
			SourceSlug:     "cisco",
			SourcePriority: 10,
			Severity:       domain.SeverityHigh,
			CVSSScore:      floatPtr(8.0),
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(earlier),
			UpdatedAt:      earlier,
		},
		{
			ID:             uuid.New(),
			SourceID:       vendorB,
			SourceSlug:     "fortinet",
			SourcePriority: 10,
			Severity:       domain.SeverityCritical,
			CVSSScore:      floatPtr(9.4),
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(earlier),
			UpdatedAt:      later, // newer updated_at wins tie-break
		},
		{
			// Pending review higher priority must NEVER affect Canonical Score.
			ID:             uuid.New(),
			SourceID:       uuid.New(),
			SourceSlug:     "agent",
			SourcePriority: 1,
			Severity:       domain.SeverityLow,
			CVSSScore:      floatPtr(2.0),
			ReviewStatus:   domain.ReviewStatusPendingReview,
			UpdatedAt:      later.Add(time.Hour),
		},
	})

	assert.True(t, res.Changed)
	assert.Equal(t, domain.SeverityCritical, vuln.CanonicalSeverity)
	require.NotNil(t, vuln.CanonicalCVSSScore)
	assert.InDelta(t, 9.4, *vuln.CanonicalCVSSScore, 0.001)
	require.NotNil(t, vuln.CanonicalScoreSourceID)
	assert.Equal(t, vendorB, *vuln.CanonicalScoreSourceID)
}

func TestComputeCanonicalState_CISAKEVForcedOverridePreservesVendorScore(t *testing.T) {
	ciscoID := uuid.New()
	kevID := uuid.New()

	kevAdded := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	kevDue := time.Date(2026, 3, 22, 0, 0, 0, 0, time.UTC)

	vuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-3001",
		CanonicalSeverity: domain.SeverityUnknown,
	}

	kevRaw := enrichRawPayload(json.RawMessage(`{"cveID":"CVE-2026-3001"}`), &advisoryMeta{
		KEV: &KEVMetadata{
			DateAdded:      &kevAdded,
			DueDate:        &kevDue,
			RansomwareUse:  true,
			RequiredAction: "Apply vendor mitigations immediately.",
			Notes:          "Actively exploited in the wild.",
		},
	})

	res := ComputeCanonicalState(vuln, []*domain.Advisory{
		{
			ID:             uuid.New(),
			SourceID:       ciscoID,
			SourceSlug:     "cisco",
			SourcePriority: 10,
			Title:          "Cisco ASA Zero-Day",
			Severity:       domain.SeverityCritical,
			CVSSScore:      floatPtr(9.8),
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(kevAdded),
			UpdatedAt:      kevAdded,
		},
		{
			ID:             uuid.New(),
			SourceID:       kevID,
			SourceSlug:     "cisa-kev",
			SourcePriority: 30,
			Title:          "CISA KEV Entry",
			Severity:       domain.SeverityUnknown,
			CVSSScore:      nil,
			RawPayload:     kevRaw,
			ReviewStatus:   domain.ReviewStatusPublished,
			PublishedAt:    timePtr(kevAdded),
			UpdatedAt:      kevAdded.Add(time.Hour),
		},
	})

	assert.True(t, res.KEVAdded)
	assert.True(t, vuln.IsKEV)
	require.NotNil(t, vuln.KEVAddedDate)
	assert.True(t, vuln.KEVAddedDate.Equal(kevAdded))
	require.NotNil(t, vuln.KEVDueDate)
	assert.True(t, vuln.KEVDueDate.Equal(kevDue))
	assert.True(t, vuln.KEVRansomwareUse)
	assert.Equal(t, "Apply vendor mitigations immediately.", vuln.KEVRequiredAction)
	assert.Equal(t, "Actively exploited in the wild.", vuln.KEVNotes)

	// Vendor Canonical Score must be preserved untouched.
	assert.Equal(t, domain.SeverityCritical, vuln.CanonicalSeverity)
	require.NotNil(t, vuln.CanonicalCVSSScore)
	assert.InDelta(t, 9.8, *vuln.CanonicalCVSSScore, 0.001)
	require.NotNil(t, vuln.CanonicalScoreSourceID)
	assert.Equal(t, ciscoID, *vuln.CanonicalScoreSourceID)
}

func TestComputeCanonicalState_RawCISAKEVFallbackAndUnlinkReset(t *testing.T) {
	kevID := uuid.New()
	vuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-3002",
		CanonicalSeverity: domain.SeverityUnknown,
	}

	// Raw CISA KEV JSON without _secra envelope should still trigger KEV override.
	ComputeCanonicalState(vuln, []*domain.Advisory{
		{
			ID:             uuid.New(),
			SourceID:       kevID,
			SourceSlug:     "cisa-kev",
			SourcePriority: 30,
			Severity:       domain.SeverityMedium,
			CVSSScore:      floatPtr(5.5),
			RawPayload: json.RawMessage(`{
				"dateAdded": "2026-04-01",
				"dueDate": "2026-04-22",
				"knownRansomwareCampaignUse": "Known",
				"requiredAction": "Patch now"
			}`),
			ReviewStatus: domain.ReviewStatusPublished,
			UpdatedAt:    time.Now().UTC(),
		},
	})

	assert.True(t, vuln.IsKEV)
	assert.True(t, vuln.KEVRansomwareUse)
	require.NotNil(t, vuln.KEVAddedDate)
	assert.Equal(t, "2026-04-01", vuln.KEVAddedDate.Format("2006-01-02"))
	require.NotNil(t, vuln.KEVDueDate)
	assert.Equal(t, "2026-04-22", vuln.KEVDueDate.Format("2006-01-02"))
	assert.Equal(t, "Patch now", vuln.KEVRequiredAction)

	// Unlinking all published advisories cleanly resets canonical state.
	resetRes := ComputeCanonicalState(vuln, nil)
	assert.True(t, resetRes.Changed)
	assert.True(t, resetRes.SeverityChanged)
	assert.Equal(t, domain.SeverityUnknown, vuln.CanonicalSeverity)
	assert.Nil(t, vuln.CanonicalCVSSScore)
	assert.Nil(t, vuln.CanonicalScoreSourceID)
	assert.False(t, vuln.IsKEV)
	assert.Nil(t, vuln.KEVAddedDate)
}
