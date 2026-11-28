package domain

import (
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// Asset represents a software, firmware, hardware, or library entry in a Team's inventory.
type Asset struct {
	bun.BaseModel `bun:"table:assets,alias:asst"`

	ID           uuid.UUID      `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TeamID       uuid.UUID      `bun:"team_id,type:uuid,notnull" json:"team_id"`
	Name         string         `bun:"name,notnull" json:"name"`
	AssetType    string         `bun:"asset_type,notnull" json:"asset_type"`
	VendorNorm   string         `bun:"vendor_norm,notnull" json:"vendor_norm"`
	ProductNorm  string         `bun:"product_norm,notnull" json:"product_norm"`
	Version      string         `bun:"version,notnull" json:"version"`
	CPE          string         `bun:"cpe,notnull" json:"cpe"`
	PURL         string         `bun:"purl,notnull" json:"purl"`
	Keywords     []string       `bun:"keywords,array,notnull" json:"keywords"`
	SourceFormat string         `bun:"source_format,notnull" json:"source_format"`
	Metadata     map[string]any `bun:"metadata,type:jsonb,notnull" json:"metadata"`
	CreatedAt    time.Time      `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt    time.Time      `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
}

// Exposure represents a matched link between a Team's Asset and a Vulnerability or Pre-CVE Advisory.
type Exposure struct {
	bun.BaseModel `bun:"table:exposures,alias:ex"`

	ID              uuid.UUID       `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TeamID          uuid.UUID       `bun:"team_id,type:uuid,notnull" json:"team_id"`
	AssetID         uuid.UUID       `bun:"asset_id,type:uuid,notnull" json:"asset_id"`
	VulnerabilityID *uuid.UUID      `bun:"vulnerability_id,type:uuid" json:"vulnerability_id,omitempty"`
	AdvisoryID      *uuid.UUID      `bun:"advisory_id,type:uuid" json:"advisory_id,omitempty"`
	MatchConfidence MatchConfidence `bun:"match_confidence,notnull" json:"match_confidence"`
	MatchedReason   string          `bun:"matched_reason,notnull" json:"matched_reason"`
	FirstDetectedAt time.Time       `bun:"first_detected_at,notnull,default:current_timestamp" json:"first_detected_at"`
	LastEvaluatedAt time.Time       `bun:"last_evaluated_at,notnull,default:current_timestamp" json:"last_evaluated_at"`
}

// ExposureView enriches an Exposure with Asset, Vulnerability/Advisory, and Team Triage details.
type ExposureView struct {
	ID              uuid.UUID       `bun:"id" json:"id"`
	TeamID          uuid.UUID       `bun:"team_id" json:"team_id"`
	AssetID         uuid.UUID       `bun:"asset_id" json:"asset_id"`
	AssetName       string          `bun:"asset_name" json:"asset_name"`
	AssetVersion    string          `bun:"asset_version" json:"asset_version"`
	VulnerabilityID *uuid.UUID      `bun:"vulnerability_id" json:"vulnerability_id,omitempty"`
	CVEID           string          `bun:"cve_id" json:"cve_id,omitempty"`
	AdvisoryID      *uuid.UUID      `bun:"advisory_id" json:"advisory_id,omitempty"`
	AdvisoryTitle   string          `bun:"advisory_title" json:"advisory_title,omitempty"`
	Severity        Severity        `bun:"severity" json:"severity"`
	CVSSScore       *float64        `bun:"cvss_score" json:"cvss_score,omitempty"`
	IsKEV           bool            `bun:"is_kev" json:"is_kev"`
	MatchConfidence MatchConfidence `bun:"match_confidence" json:"match_confidence"`
	MatchedReason   string          `bun:"matched_reason" json:"matched_reason"`
	TriageStatus    TriageStatus    `bun:"triage_status" json:"triage_status"`
	FirstDetectedAt time.Time       `bun:"first_detected_at" json:"first_detected_at"`
	LastEvaluatedAt time.Time       `bun:"last_evaluated_at" json:"last_evaluated_at"`
}

// TriageRecord stores a Team's handling state for a Vulnerability or Pre-CVE Advisory.
type TriageRecord struct {
	bun.BaseModel `bun:"table:triage_records,alias:tr"`

	ID              uuid.UUID    `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TeamID          uuid.UUID    `bun:"team_id,type:uuid,notnull" json:"team_id"`
	VulnerabilityID *uuid.UUID   `bun:"vulnerability_id,type:uuid" json:"vulnerability_id,omitempty"`
	AdvisoryID      *uuid.UUID   `bun:"advisory_id,type:uuid" json:"advisory_id,omitempty"`
	Status          TriageStatus `bun:"status,notnull" json:"status"`
	UpdatedByID     *uuid.UUID   `bun:"updated_by_id,type:uuid" json:"updated_by_id,omitempty"`
	UpdatedAt       time.Time    `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
	CreatedAt       time.Time    `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`

	// Optional joined display field.
	UpdatedByName string `bun:"updated_by_name,scanonly" json:"updated_by_name,omitempty"`
}

// TriageNote is a human- or Agent-authored assessment comment attached to a TriageRecord.
type TriageNote struct {
	bun.BaseModel `bun:"table:triage_notes,alias:tn"`

	ID             uuid.UUID  `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TriageRecordID uuid.UUID  `bun:"triage_record_id,type:uuid,notnull" json:"triage_record_id"`
	AuthorType     ActorType  `bun:"author_type,notnull" json:"author_type"`
	AuthorID       *uuid.UUID `bun:"author_id,type:uuid" json:"author_id,omitempty"`
	BodyMarkdown   string     `bun:"body_markdown,notnull" json:"body_markdown"`
	CreatedAt      time.Time  `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`

	// Optional joined display field.
	AuthorName string `bun:"author_name,scanonly" json:"author_name,omitempty"`
}
