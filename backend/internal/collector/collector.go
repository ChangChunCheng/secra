package collector

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

// FetchRequest carries pagination/watermark state and optional date bounds into a Collector.Fetch invocation.
type FetchRequest struct {
	Cursor     map[string]any // Source-specific watermark (lastModified, lastGUID, pageToken)
	Since      time.Time      // Used for initial backfill (default: now - 90d) or CLI range
	Until      time.Time      // Optional upper bound for range/backfill queries
	IsBackfill bool           // True during initial startup backfill or CLI historical backfill
	Config     map[string]any // Source-specific runtime configuration loaded from sources.config
}

// SourceMetadata describes static capabilities and defaults for a Collector.
type SourceMetadata struct {
	Slug            string
	Name            string
	Category        string // vendor, nvd, kev, cert, generic
	Region          string // US, EU, JP, TW, GLOBAL
	Protocol        string // nvd_api_v2, cisa_kev, csaf_2_0, euvd_api, jvn_api, rss, atom
	DefaultCron     string // 5-field or 6-field cron expression
	DefaultPriority int    // Lower wins Canonical Score priority (10=vendor, 20=nvd, 30=cert/kev)
	Description     string
}

// NormalizedAffectedPackage is the collector-normalized representation of an affected product/version range.
type NormalizedAffectedPackage struct {
	VendorNorm            string
	ProductNorm           string
	CPE                   string
	PURL                  string
	Ecosystem             string
	VersionScheme         domain.VersionScheme
	VersionStart          string
	VersionStartInclusive bool
	VersionEnd            string
	VersionEndInclusive   bool
	FixedVersion          string
}

// NormalizedReference is an external reference URL cited by a NormalizedAdvisory.
type NormalizedReference struct {
	URL     string
	RefType string
	Label   string
	Tags    []string
}

// KEVMetadata carries CISA Known Exploited Vulnerabilities (KEV) Exploitation Signal data.
type KEVMetadata struct {
	DateAdded      *time.Time
	DueDate        *time.Time
	RansomwareUse  bool
	RequiredAction string
	Notes          string
}

// NormalizedAdvisory is the canonical payload returned by all Collectors before entering ingest.Pipeline.
type NormalizedAdvisory struct {
	ExternalID       string
	Region           string // US, EU, JP, TW, GLOBAL
	Title            string
	Summary          string
	ContentMarkdown  string
	SourceURL        string
	Severity         string // CRITICAL, HIGH, MEDIUM, LOW, INFO, UNKNOWN
	CVSSScore        *float64
	CVSSVector       string
	Remediation      string
	Tags             []string
	CWEs             []string
	CVEIDs           []string // 0..N; empty denotes a Pre-CVE Advisory
	ExtractCVEs      bool     // When true, ingest.Pipeline also regex-extracts CVE IDs from title/summary/content
	AffectedPackages []NormalizedAffectedPackage
	References       []NormalizedReference
	KEVSignal        *KEVMetadata
	EPSSScore        *float64
	EPSSPercentile   *float64
	PublishedAt      time.Time
	UpdatedAt        time.Time
	RawPayload       json.RawMessage
}

// Collector is the pluggable interface implemented by every SECRA v2 intelligence Source worker.
type Collector interface {
	Slug() string
	Metadata() SourceMetadata
	Fetch(ctx context.Context, req FetchRequest) (advisories []NormalizedAdvisory, nextCursor map[string]any, err error)
}

// DynamicCollectorFactory instantiates a Collector dynamically from a database-backed Source record
// (such as custom admin-configured CSAF 2.0 or RSS/Atom feeds).
type DynamicCollectorFactory func(source *domain.Source) (Collector, error)

// ToIngestInput converts a Collector's NormalizedAdvisory into an ingest.IngestAdvisoryInput
// ready for ingest.Pipeline.IngestAdvisory.
func ToIngestInput(sourceID uuid.UUID, sourceSlug string, adv NormalizedAdvisory) ingest.IngestAdvisoryInput {
	var srcIDPtr *uuid.UUID
	if sourceID != uuid.Nil {
		id := sourceID
		srcIDPtr = &id
	}

	var publishedAt *time.Time
	if !adv.PublishedAt.IsZero() {
		t := adv.PublishedAt.UTC()
		publishedAt = &t
	}

	var updatedAt *time.Time
	if !adv.UpdatedAt.IsZero() {
		t := adv.UpdatedAt.UTC()
		updatedAt = &t
	}

	pkgs := make([]ingest.AffectedPackageInput, 0, len(adv.AffectedPackages))
	for _, p := range adv.AffectedPackages {
		pkgs = append(pkgs, ingest.AffectedPackageInput{
			VendorNorm:            p.VendorNorm,
			ProductNorm:           p.ProductNorm,
			CPE:                   p.CPE,
			PURL:                  p.PURL,
			Ecosystem:             p.Ecosystem,
			VersionScheme:         p.VersionScheme,
			VersionStart:          p.VersionStart,
			VersionStartInclusive: p.VersionStartInclusive,
			VersionEnd:            p.VersionEnd,
			VersionEndInclusive:   p.VersionEndInclusive,
			FixedVersion:          p.FixedVersion,
		})
	}

	refs := make([]ingest.ReferenceInput, 0, len(adv.References))
	for _, r := range adv.References {
		refs = append(refs, ingest.ReferenceInput{
			URL:     r.URL,
			RefType: r.RefType,
			Label:   r.Label,
			Tags:    copyStringSlice(r.Tags),
		})
	}

	var kev *ingest.KEVMetadata
	if adv.KEVSignal != nil {
		kev = &ingest.KEVMetadata{
			DateAdded:      copyTimePtr(adv.KEVSignal.DateAdded),
			DueDate:        copyTimePtr(adv.KEVSignal.DueDate),
			RansomwareUse:  adv.KEVSignal.RansomwareUse,
			RequiredAction: adv.KEVSignal.RequiredAction,
			Notes:          adv.KEVSignal.Notes,
		}
	}

	var rawCopy json.RawMessage
	if len(adv.RawPayload) > 0 {
		rawCopy = make(json.RawMessage, len(adv.RawPayload))
		copy(rawCopy, adv.RawPayload)
	}

	return ingest.IngestAdvisoryInput{
		SourceID:            srcIDPtr,
		SourceSlug:          strings.TrimSpace(sourceSlug),
		ExternalID:          adv.ExternalID,
		Region:              adv.Region,
		Title:               adv.Title,
		Summary:             adv.Summary,
		ContentMarkdown:     adv.ContentMarkdown,
		RawPayload:          rawCopy,
		SourceURL:           adv.SourceURL,
		Severity:            parseSeverityString(adv.Severity),
		CVSSScore:           copyFloat64Ptr(adv.CVSSScore),
		CVSSVector:          adv.CVSSVector,
		Remediation:         adv.Remediation,
		Tags:                copyStringSlice(adv.Tags),
		CWEs:                copyStringSlice(adv.CWEs),
		CVEIDs:              copyStringSlice(adv.CVEIDs),
		ExtractCVEsFromText: adv.ExtractCVEs,
		AffectedPackages:    pkgs,
		References:          refs,
		KEVSignal:           kev,
		EPSSScore:           copyFloat64Ptr(adv.EPSSScore),
		EPSSPercentile:      copyFloat64Ptr(adv.EPSSPercentile),
		SubmittedByType:     domain.SubmittedByCollector,
		PublishedAt:         publishedAt,
		UpdatedAt:           updatedAt,
	}
}

func parseSeverityString(raw string) domain.Severity {
	norm := domain.Severity(strings.ToUpper(strings.TrimSpace(raw)))
	if norm.IsValid() {
		return norm
	}
	return ""
}

func copyFloat64Ptr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func copyStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
