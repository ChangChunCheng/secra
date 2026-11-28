package ingest

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// KEVMetadata carries CISA Known Exploited Vulnerabilities (KEV) Exploitation Signal data.
type KEVMetadata struct {
	DateAdded      *time.Time `json:"date_added,omitempty"`
	DueDate        *time.Time `json:"due_date,omitempty"`
	RansomwareUse  bool       `json:"ransomware_use,omitempty"`
	RequiredAction string     `json:"required_action,omitempty"`
	Notes          string     `json:"notes,omitempty"`
}

// AffectedPackageInput describes an affected software, firmware, hardware, or library range.
type AffectedPackageInput struct {
	VendorNorm            string               `json:"vendor_norm,omitempty"`
	ProductNorm           string               `json:"product_norm,omitempty"`
	CPE                   string               `json:"cpe,omitempty"`
	PURL                  string               `json:"purl,omitempty"`
	Ecosystem             string               `json:"ecosystem,omitempty"`
	VersionScheme         domain.VersionScheme `json:"version_scheme,omitempty"`
	VersionStart          string               `json:"version_start,omitempty"`
	VersionStartInclusive bool                 `json:"version_start_inclusive,omitempty"`
	VersionEnd            string               `json:"version_end,omitempty"`
	VersionEndInclusive   bool                 `json:"version_end_inclusive,omitempty"`
	FixedVersion          string               `json:"fixed_version,omitempty"`
}

// ReferenceInput describes an external reference URL cited by an Advisory.
type ReferenceInput struct {
	URL     string   `json:"url"`
	RefType string   `json:"ref_type,omitempty"`
	Label   string   `json:"label,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

// IngestAdvisoryInput is the normalized ingestion payload consumed by Pipeline.IngestAdvisory
// from Collectors, manual User submissions, and Agent submissions.
type IngestAdvisoryInput struct {
	SourceID            *uuid.UUID
	SourceSlug          string
	ExternalID          string
	Region              string
	Title               string
	Summary             string
	ContentMarkdown     string
	RawPayload          json.RawMessage
	SourceURL           string
	Severity            domain.Severity
	CVSSScore           *float64
	CVSSVector          string
	Remediation         string
	Tags                []string
	CWEs                []string
	CVEIDs              []string
	ExtractCVEsFromText bool
	AffectedPackages    []AffectedPackageInput
	References          []ReferenceInput
	KEVSignal           *KEVMetadata
	EPSSScore           *float64
	EPSSPercentile      *float64
	TrustTier           domain.TrustTier
	ReviewStatus        domain.ReviewStatus
	ReviewNote          string
	SubmittedByType     domain.SubmittedByType
	SubmittedByID       *uuid.UUID
	PublishedAt         *time.Time
	UpdatedAt           *time.Time
}

// IngestResult summarizes the idempotent outcome of Pipeline.IngestAdvisory.
type IngestResult struct {
	Advisory               *domain.Advisory
	Created                bool
	Updated                bool
	Unchanged              bool
	LinkedVulnerabilityIDs []uuid.UUID
	LinkedCVEIDs           []string
}

// RecomputeResult summarizes changes produced by Canonical Score recomputation.
type RecomputeResult struct {
	Vulnerability   *domain.Vulnerability
	SeverityChanged bool
	KEVAdded        bool
	Changed         bool
}

// advisoryMeta is stored under RawPayload["_secra"] to preserve structured metadata
// (KEV signal, CWEs, EPSS, and unlinked CVE IDs for pending_review advisories)
// across recomputations and review approvals.
type advisoryMeta struct {
	KEV            *KEVMetadata `json:"kev,omitempty"`
	CWEs           []string     `json:"cwes,omitempty"`
	EPSSScore      *float64     `json:"epss_score,omitempty"`
	EPSSPercentile *float64     `json:"epss_percentile,omitempty"`
	CVEIDs         []string     `json:"cve_ids,omitempty"`
}

func (m *advisoryMeta) isEmpty() bool {
	if m == nil {
		return true
	}
	return m.KEV == nil &&
		len(m.CWEs) == 0 &&
		m.EPSSScore == nil &&
		m.EPSSPercentile == nil &&
		len(m.CVEIDs) == 0
}
