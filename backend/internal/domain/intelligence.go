package domain

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// Source represents an external or internal origin of Advisories.
type Source struct {
	bun.BaseModel `bun:"table:sources,alias:s"`

	ID            uuid.UUID      `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	Slug          string         `bun:"slug,notnull" json:"slug"`
	Name          string         `bun:"name,notnull" json:"name"`
	Category      string         `bun:"category,notnull" json:"category"`
	Region        string         `bun:"region,notnull" json:"region"`
	Protocol      string         `bun:"protocol,notnull" json:"protocol"`
	TrustTier     TrustTier      `bun:"trust_tier,notnull" json:"trust_tier"`
	PriorityRank  int            `bun:"priority_rank,notnull" json:"priority_rank"`
	ScheduleCron  string         `bun:"schedule_cron,notnull" json:"schedule_cron"`
	Config        map[string]any `bun:"config,type:jsonb,notnull" json:"config"`
	Enabled       bool           `bun:"enabled,notnull" json:"enabled"`
	BuiltIn       bool           `bun:"built_in,notnull" json:"built_in"`
	CursorState   map[string]any `bun:"cursor_state,type:jsonb,notnull" json:"cursor_state"`
	LastSuccessAt *time.Time     `bun:"last_success_at" json:"last_success_at,omitempty"`
	LastError     string         `bun:"last_error,notnull" json:"last_error"`
	CreatedAt     time.Time      `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt     time.Time      `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`

	// Optional read-only field populated from latest CollectorRun.
	LastRunStatus CollectorRunStatus `bun:"last_run_status,scanonly" json:"last_run_status,omitempty"`
}

// CollectorRun captures an execution record for a Collector worker.
type CollectorRun struct {
	bun.BaseModel `bun:"table:collector_runs,alias:cr"`

	ID            uuid.UUID          `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	SourceID      uuid.UUID          `bun:"source_id,type:uuid,notnull" json:"source_id"`
	Status        CollectorRunStatus `bun:"status,notnull" json:"status"`
	StartedAt     time.Time          `bun:"started_at,notnull,default:current_timestamp" json:"started_at"`
	FinishedAt    *time.Time         `bun:"finished_at" json:"finished_at,omitempty"`
	ItemsFetched  int                `bun:"items_fetched,notnull" json:"items_fetched"`
	ItemsUpserted int                `bun:"items_upserted,notnull" json:"items_upserted"`
	ErrorMessage  string             `bun:"error_message,notnull" json:"error_message"`
	IsBackfill    bool               `bun:"is_backfill,notnull" json:"is_backfill"`

	// Joined display field.
	SourceSlug string `bun:"source_slug,scanonly" json:"source_slug,omitempty"`
}

// Vulnerability is a canonical security flaw (typically identified by a CVE ID)
// consolidating Canonical Score and Exploitation Signals across linked Advisories.
type Vulnerability struct {
	bun.BaseModel `bun:"table:vulnerabilities,alias:v"`

	ID                     uuid.UUID  `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	CVEID                  string     `bun:"cve_id,notnull" json:"cve_id"`
	Title                  string     `bun:"title,notnull" json:"title"`
	Summary                string     `bun:"summary,notnull" json:"summary"`
	CanonicalSeverity      Severity   `bun:"canonical_severity,notnull" json:"canonical_severity"`
	CanonicalCVSSScore     *float64   `bun:"canonical_cvss_score" json:"canonical_cvss_score,omitempty"`
	CanonicalCVSSVector    string     `bun:"canonical_cvss_vector,notnull" json:"canonical_cvss_vector"`
	CanonicalScoreSourceID *uuid.UUID `bun:"canonical_score_source_id,type:uuid" json:"canonical_score_source_id,omitempty"`
	IsKEV                  bool       `bun:"is_kev,notnull" json:"is_kev"`
	KEVAddedDate           *time.Time `bun:"kev_added_date" json:"kev_added_date,omitempty"`
	KEVDueDate             *time.Time `bun:"kev_due_date" json:"kev_due_date,omitempty"`
	KEVRansomwareUse       bool       `bun:"kev_ransomware_use,notnull" json:"kev_ransomware_use"`
	KEVRequiredAction      string     `bun:"kev_required_action,notnull" json:"kev_required_action"`
	KEVNotes               string     `bun:"kev_notes,notnull" json:"kev_notes"`
	EPSSScore              *float64   `bun:"epss_score" json:"epss_score,omitempty"`
	EPSSPercentile         *float64   `bun:"epss_percentile" json:"epss_percentile,omitempty"`
	CWEs                   []string   `bun:"cwes,array,notnull" json:"cwes"`
	PublishedAt            *time.Time `bun:"published_at" json:"published_at,omitempty"`
	ModifiedAt             *time.Time `bun:"modified_at" json:"modified_at,omitempty"`
	SearchTSV              *string    `bun:"search_tsv,scanonly" json:"-"`
	CreatedAt              time.Time  `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt              time.Time  `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`

	// Optional enriched read-only fields for list/dossier views.
	CanonicalScoreSourceSlug string       `bun:"canonical_score_source_slug,scanonly" json:"canonical_score_source_slug,omitempty"`
	Regions                  []string     `bun:"regions,array,scanonly" json:"regions,omitempty"`
	SourceSlugs              []string     `bun:"source_slugs,array,scanonly" json:"source_slugs,omitempty"`
	AdvisoryCount            int          `bun:"advisory_count,scanonly" json:"advisory_count,omitempty"`
	TeamExposureCount        int          `bun:"team_exposure_count,scanonly" json:"team_exposure_count,omitempty"`
	TeamTriageStatus         TriageStatus `bun:"team_triage_status,scanonly" json:"team_triage_status,omitempty"`
}

// Advisory is an individual security notice published by a single Source.
// An Advisory may reference zero (Pre-CVE Advisory), one, or many Vulnerabilities.
type Advisory struct {
	bun.BaseModel `bun:"table:advisories,alias:a"`

	ID              uuid.UUID       `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	SourceID        uuid.UUID       `bun:"source_id,type:uuid,notnull" json:"source_id"`
	ExternalID      string          `bun:"external_id,notnull" json:"external_id"`
	Region          string          `bun:"region,notnull" json:"region"`
	Title           string          `bun:"title,notnull" json:"title"`
	Summary         string          `bun:"summary,notnull" json:"summary"`
	ContentMarkdown string          `bun:"content_markdown,notnull" json:"content_markdown"`
	RawPayload      json.RawMessage `bun:"raw_payload,type:jsonb,notnull" json:"raw_payload"`
	SourceURL       string          `bun:"source_url,notnull" json:"source_url"`
	Severity        Severity        `bun:"severity,notnull" json:"severity"`
	CVSSScore       *float64        `bun:"cvss_score" json:"cvss_score,omitempty"`
	CVSSVector      string          `bun:"cvss_vector,notnull" json:"cvss_vector"`
	Remediation     string          `bun:"remediation,notnull" json:"remediation"`
	Tags            []string        `bun:"tags,array,notnull" json:"tags"`
	TrustTier       TrustTier       `bun:"trust_tier,notnull" json:"trust_tier"`
	ReviewStatus    ReviewStatus    `bun:"review_status,notnull" json:"review_status"`
	ReviewNote      string          `bun:"review_note,notnull" json:"review_note"`
	SubmittedByType SubmittedByType `bun:"submitted_by_type,notnull" json:"submitted_by_type"`
	SubmittedByID   *uuid.UUID      `bun:"submitted_by_id,type:uuid" json:"submitted_by_id,omitempty"`
	ReviewedByID    *uuid.UUID      `bun:"reviewed_by_id,type:uuid" json:"reviewed_by_id,omitempty"`
	PublishedAt     *time.Time      `bun:"published_at" json:"published_at,omitempty"`
	UpdatedAt       time.Time       `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
	ContentHash     string          `bun:"content_hash,notnull" json:"content_hash"`
	SearchTSV       *string         `bun:"search_tsv,scanonly" json:"-"`
	CreatedAt       time.Time       `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`

	// Enriched read-only metadata populated on read queries.
	SourceSlug      string               `bun:"source_slug,scanonly" json:"source_slug,omitempty"`
	SourceName      string               `bun:"source_name,scanonly" json:"source_name,omitempty"`
	SourcePriority  int                  `bun:"source_priority,scanonly" json:"source_priority,omitempty"`
	SubmittedByName string               `bun:"submitted_by_name,scanonly" json:"submitted_by_name,omitempty"`
	CVEIDs          []string             `bun:"cve_ids,array,scanonly" json:"cve_ids,omitempty"`
	Affected        []*AffectedPackage   `bun:"-" json:"affected_packages,omitempty"`
	References      []*AdvisoryReference `bun:"-" json:"references,omitempty"`
}

// AdvisoryVulnerability links an Advisory to a canonical Vulnerability (0..N per Advisory).
type AdvisoryVulnerability struct {
	bun.BaseModel `bun:"table:advisory_vulnerabilities,alias:av"`

	AdvisoryID      uuid.UUID `bun:"advisory_id,pk,type:uuid" json:"advisory_id"`
	VulnerabilityID uuid.UUID `bun:"vulnerability_id,pk,type:uuid" json:"vulnerability_id"`
	CreatedAt       time.Time `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
}

// AffectedPackage records an affected product/version range declared by an Advisory.
type AffectedPackage struct {
	bun.BaseModel `bun:"table:affected_packages,alias:ap"`

	ID                    uuid.UUID     `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	AdvisoryID            uuid.UUID     `bun:"advisory_id,type:uuid,notnull" json:"advisory_id"`
	VulnerabilityID       *uuid.UUID    `bun:"vulnerability_id,type:uuid" json:"vulnerability_id,omitempty"`
	VendorNorm            string        `bun:"vendor_norm,notnull" json:"vendor_norm"`
	ProductNorm           string        `bun:"product_norm,notnull" json:"product_norm"`
	CPE                   string        `bun:"cpe,notnull" json:"cpe"`
	PURL                  string        `bun:"purl,notnull" json:"purl"`
	Ecosystem             string        `bun:"ecosystem,notnull" json:"ecosystem"`
	VersionScheme         VersionScheme `bun:"version_scheme,notnull" json:"version_scheme"`
	VersionStart          string        `bun:"version_start,notnull" json:"version_start"`
	VersionStartInclusive bool          `bun:"version_start_inclusive,notnull" json:"version_start_inclusive"`
	VersionEnd            string        `bun:"version_end,notnull" json:"version_end"`
	VersionEndInclusive   bool          `bun:"version_end_inclusive,notnull" json:"version_end_inclusive"`
	FixedVersion          string        `bun:"fixed_version,notnull" json:"fixed_version"`
}

// AdvisoryReference stores an external citation URL belonging to an Advisory.
type AdvisoryReference struct {
	bun.BaseModel `bun:"table:advisory_references,alias:ar"`

	ID         uuid.UUID `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	AdvisoryID uuid.UUID `bun:"advisory_id,type:uuid,notnull" json:"advisory_id"`
	URL        string    `bun:"url,notnull" json:"url"`
	RefType    string    `bun:"ref_type,notnull" json:"ref_type"`
	Label      string    `bun:"label,notnull" json:"label"`
	Tags       []string  `bun:"tags,array,notnull" json:"tags"`
}

// SourceScoreEntry compares per-Source severity and CVSS scoring inside a CVE Dossier.
type SourceScoreEntry struct {
	SourceID     uuid.UUID  `json:"source_id"`
	SourceSlug   string     `json:"source_slug"`
	SourceName   string     `json:"source_name"`
	Region       string     `json:"region"`
	PriorityRank int        `json:"priority_rank"`
	AdvisoryID   uuid.UUID  `json:"advisory_id"`
	ExternalID   string     `json:"external_id"`
	Severity     Severity   `json:"severity"`
	CVSSScore    *float64   `json:"cvss_score,omitempty"`
	CVSSVector   string     `json:"cvss_vector"`
	IsCanonical  bool       `json:"is_canonical"`
	PublishedAt  *time.Time `json:"published_at,omitempty"`
}

// CVEDossier is the consolidated, cross-source view of a single Vulnerability.
type CVEDossier struct {
	Vulnerability    *Vulnerability       `json:"vulnerability"`
	ScoreMatrix      []*SourceScoreEntry  `json:"score_matrix"`
	Advisories       []*Advisory          `json:"advisories"`
	AffectedPackages []*AffectedPackage   `json:"affected_packages"`
	References       []*AdvisoryReference `json:"references"`
	Exposures        []*ExposureView      `json:"exposures,omitempty"`
	TriageRecord     *TriageRecord        `json:"triage_record,omitempty"`
	TriageNotes      []*TriageNote        `json:"triage_notes,omitempty"`
}

// CollectorHealthSummary provides a compact Source/Collector status for the Intel Dashboard.
type CollectorHealthSummary struct {
	SourceID      uuid.UUID          `json:"source_id"`
	SourceSlug    string             `json:"source_slug"`
	SourceName    string             `json:"source_name"`
	Region        string             `json:"region"`
	Enabled       bool               `json:"enabled"`
	LastStatus    CollectorRunStatus `json:"last_status"`
	LastSuccessAt *time.Time         `json:"last_success_at,omitempty"`
	LastError     string             `json:"last_error"`
}

// DashboardStats holds KPI counts and summaries for the Intel Dashboard.
type DashboardStats struct {
	TotalVulnerabilities       int64                     `json:"total_vulnerabilities"`
	CriticalCount              int64                     `json:"critical_count"`
	HighCount                  int64                     `json:"high_count"`
	KEVCount                   int64                     `json:"kev_count"`
	PreCVEAdvisoryCount        int64                     `json:"pre_cve_advisory_count"`
	PendingReviewCount         int64                     `json:"pending_review_count"`
	TeamExposureCount          int64                     `json:"team_exposure_count"`
	TeamConfirmedExposureCount int64                     `json:"team_confirmed_exposure_count"`
	RecentAdvisories           []*Advisory               `json:"recent_advisories,omitempty"`
	CollectorHealth            []*CollectorHealthSummary `json:"collector_health,omitempty"`
}
