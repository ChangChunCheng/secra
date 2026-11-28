package ingest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// PipelineDeps wires the repositories and EventBus needed by the ingestion pipeline.
type PipelineDeps struct {
	Sources         domain.SourceRepository
	Advisories      domain.AdvisoryRepository
	Vulnerabilities domain.VulnerabilityRepository
	Exposures       domain.ExposureRepository // optional: cleans up Pre-CVE exposures when CVE IDs link
	EventBus        domain.EventBus           // optional: publishes AdvisoryPublishedEvent & VulnerabilityUpdatedEvent
}

// Pipeline performs idempotent Advisory ingestion, CVE extraction/linking,
// Pre-CVE auto-linking, Canonical Score recomputation, and DomainEvent emission.
type Pipeline struct {
	sources         domain.SourceRepository
	advisories      domain.AdvisoryRepository
	vulnerabilities domain.VulnerabilityRepository
	exposures       domain.ExposureRepository
	eventBus        domain.EventBus
}

// NewPipeline constructs a new ingestion Pipeline.
func NewPipeline(deps PipelineDeps) *Pipeline {
	return &Pipeline{
		sources:         deps.Sources,
		advisories:      deps.Advisories,
		vulnerabilities: deps.Vulnerabilities,
		exposures:       deps.Exposures,
		eventBus:        deps.EventBus,
	}
}

// IngestAdvisory idempotently ingests an Advisory from a Collector, User, or Agent.
//
// Guarantees:
//   - Deduplicates by (source_id, external_id); if content_hash, review_status, and linked
//     CVE set are unchanged, returns Unchanged: true without redundant DB writes or duplicate events.
//   - When review_status == published: upserts stub Vulnerabilities for every extracted CVE ID,
//     replaces advisory_vulnerabilities links, handles Pre-CVE auto-linking, recomputes Canonical Scores
//     for all newly and previously linked Vulnerabilities, and publishes AdvisoryPublishedEvent &
//     VulnerabilityUpdatedEvent on the EventBus.
//   - When review_status != published (e.g., pending_review): persists the Advisory, AffectedPackages,
//     and References without creating Vulnerability stubs, without affecting Canonical Scores,
//     and without publishing events.
func (p *Pipeline) IngestAdvisory(ctx context.Context, input IngestAdvisoryInput) (*IngestResult, error) {
	externalID := strings.TrimSpace(input.ExternalID)
	title := strings.TrimSpace(input.Title)
	if externalID == "" {
		return nil, fmt.Errorf("%w: external_id is required", domain.ErrInvalidInput)
	}
	if title == "" {
		return nil, fmt.Errorf("%w: title is required", domain.ErrInvalidInput)
	}
	if input.CVSSScore != nil && (*input.CVSSScore < 0 || *input.CVSSScore > 10) {
		return nil, fmt.Errorf("%w: cvss_score must be between 0.0 and 10.0", domain.ErrInvalidInput)
	}

	source, err := p.resolveSource(ctx, input.SourceID, input.SourceSlug)
	if err != nil {
		return nil, err
	}

	// Normalize core fields.
	region := strings.ToUpper(strings.TrimSpace(input.Region))
	if region == "" {
		region = source.Region
	}
	if region == "" {
		region = "GLOBAL"
	}

	severity := input.Severity
	if !severity.IsValid() {
		if input.CVSSScore != nil {
			severity = SeverityFromCVSS(*input.CVSSScore)
		} else {
			severity = domain.SeverityUnknown
		}
	}

	trustTier := input.TrustTier
	if !trustTier.IsValid() {
		trustTier = source.TrustTier
	}
	if !trustTier.IsValid() {
		trustTier = domain.TrustTierOfficial
	}

	reviewStatus := input.ReviewStatus
	if !reviewStatus.IsValid() {
		if trustTier == domain.TrustTierReviewRequired {
			reviewStatus = domain.ReviewStatusPendingReview
		} else {
			reviewStatus = domain.ReviewStatusPublished
		}
	}

	submittedByType := input.SubmittedByType
	if !submittedByType.IsValid() {
		submittedByType = domain.SubmittedByCollector
	}

	cveIDs := NormalizeCVEIDs(input.CVEIDs, input.ExtractCVEsFromText, title, input.Summary, input.ContentMarkdown)
	cwes := NormalizeCWEIDs(input.CWEs...)
	tags := NormalizeTags(input.Tags)
	normPkgs := normalizeAffectedPackageInputs(input.AffectedPackages)
	normRefs := normalizeReferenceInputs(input.References)

	// Build normalized copy for deterministic content hash.
	hashInput := input
	hashInput.ExternalID = externalID
	hashInput.Region = region
	hashInput.Title = title
	hashInput.Severity = severity
	hashInput.Tags = tags
	hashInput.CWEs = cwes
	hashInput.CVEIDs = cveIDs
	hashInput.ExtractCVEsFromText = false
	hashInput.AffectedPackages = normPkgs
	hashInput.References = normRefs
	contentHash := ComputeContentHash(hashInput)

	// Check for existing advisory by (source_id, external_id).
	existing, err := p.advisories.GetBySourceExternalID(ctx, source.ID, externalID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, fmt.Errorf("lookup existing advisory (%s, %s): %w", source.Slug, externalID, err)
	}

	var prevVulnIDs []uuid.UUID
	var prevWasPreCVE bool
	if existing != nil {
		existingCVEs := existing.CVEIDs
		if existing.ReviewStatus != domain.ReviewStatusPublished && len(existingCVEs) == 0 {
			existingCVEs = ExtractStoredCVEIDs(existing.RawPayload)
		}

		// Idempotency check: skip writes and events when nothing changed.
		if existing.ContentHash == contentHash &&
			existing.ReviewStatus == reviewStatus &&
			stringSlicesEqual(existingCVEs, cveIDs) {
			if err := p.hydrateAdvisoryChildren(ctx, existing); err != nil {
				return nil, err
			}
			existing.CVEIDs = existingCVEs
			var linkedIDs []uuid.UUID
			if existing.ReviewStatus == domain.ReviewStatusPublished {
				linkedIDs, err = p.resolveVulnerabilityIDsByCVEs(ctx, existingCVEs)
				if err != nil {
					return nil, err
				}
			}
			return &IngestResult{
				Advisory:               existing,
				Unchanged:              true,
				LinkedVulnerabilityIDs: linkedIDs,
				LinkedCVEIDs:           existingCVEs,
			}, nil
		}

		prevWasPreCVE = existing.ReviewStatus == domain.ReviewStatusPublished && len(existing.CVEIDs) == 0
		if len(existing.CVEIDs) > 0 {
			prevVulnIDs, err = p.resolveVulnerabilityIDsByCVEs(ctx, existing.CVEIDs)
			if err != nil {
				return nil, err
			}
		}
	}

	now := time.Now().UTC()
	updatedAt := now
	if input.UpdatedAt != nil && !input.UpdatedAt.IsZero() {
		updatedAt = input.UpdatedAt.UTC()
	}

	meta := &advisoryMeta{
		KEV:            input.KEVSignal,
		CWEs:           cwes,
		EPSSScore:      copyFloatPtr(input.EPSSScore),
		EPSSPercentile: copyFloatPtr(input.EPSSPercentile),
	}
	if reviewStatus != domain.ReviewStatusPublished && len(cveIDs) > 0 {
		meta.CVEIDs = cveIDs
	}

	adv := &domain.Advisory{
		SourceID:        source.ID,
		ExternalID:      externalID,
		Region:          region,
		Title:           title,
		Summary:         strings.TrimSpace(input.Summary),
		ContentMarkdown: strings.TrimSpace(input.ContentMarkdown),
		RawPayload:      enrichRawPayload(input.RawPayload, meta),
		SourceURL:       strings.TrimSpace(input.SourceURL),
		Severity:        severity,
		CVSSScore:       copyFloatPtr(input.CVSSScore),
		CVSSVector:      strings.TrimSpace(input.CVSSVector),
		Remediation:     strings.TrimSpace(input.Remediation),
		Tags:            tags,
		TrustTier:       trustTier,
		ReviewStatus:    reviewStatus,
		ReviewNote:      strings.TrimSpace(input.ReviewNote),
		SubmittedByType: submittedByType,
		SubmittedByID:   copyUUIDPtr(input.SubmittedByID),
		PublishedAt:     copyTimePtr(input.PublishedAt),
		UpdatedAt:       updatedAt,
		ContentHash:     contentHash,
	}
	if existing != nil {
		adv.ID = existing.ID
	}

	if err := p.advisories.Upsert(ctx, adv); err != nil {
		return nil, fmt.Errorf("upsert advisory (%s, %s): %w", source.Slug, externalID, err)
	}

	created := existing == nil
	updated := existing != nil

	var linkedVulnIDs []uuid.UUID
	var singleVulnID *uuid.UUID

	if reviewStatus == domain.ReviewStatusPublished {
		linkedVulnIDs, err = p.ensureAndLinkVulnerabilities(ctx, adv.ID, cveIDs)
		if err != nil {
			return nil, err
		}
		if len(linkedVulnIDs) == 1 {
			id := linkedVulnIDs[0]
			singleVulnID = &id
		}
	} else if len(prevVulnIDs) > 0 {
		// Advisory transitioned out of published state: unlink previous vulnerabilities.
		if err := p.advisories.ReplaceVulnerabilityLinks(ctx, adv.ID, nil); err != nil {
			return nil, fmt.Errorf("clear vulnerability links for non-published advisory %s: %w", adv.ID, err)
		}
	}

	pkgs := buildAffectedPackages(adv.ID, singleVulnID, normPkgs)
	if err := p.advisories.ReplaceAffectedPackages(ctx, adv.ID, pkgs); err != nil {
		return nil, fmt.Errorf("replace affected packages for advisory %s: %w", adv.ID, err)
	}

	refs := buildAdvisoryReferences(adv.ID, normRefs)
	if err := p.advisories.ReplaceReferences(ctx, adv.ID, refs); err != nil {
		return nil, fmt.Errorf("replace references for advisory %s: %w", adv.ID, err)
	}

	// Clean up Pre-CVE exposures if a Pre-CVE Advisory just auto-linked to CVE(s).
	if prevWasPreCVE && reviewStatus == domain.ReviewStatusPublished && len(linkedVulnIDs) > 0 && p.exposures != nil {
		if err := p.exposures.DeletePreCVEByAdvisory(ctx, adv.ID); err != nil {
			return nil, fmt.Errorf("delete pre-cve exposures for auto-linked advisory %s: %w", adv.ID, err)
		}
	}

	// Recompute Canonical Scores for all affected vulnerabilities (newly linked + previously linked).
	affectedVulnIDs := uniqueUUIDs(linkedVulnIDs, prevVulnIDs)
	recomputeResults := make([]*RecomputeResult, 0, len(affectedVulnIDs))
	if reviewStatus == domain.ReviewStatusPublished || len(prevVulnIDs) > 0 {
		for _, vid := range affectedVulnIDs {
			res, err := p.RecomputeVulnerability(ctx, vid)
			if err != nil {
				return nil, err
			}
			recomputeResults = append(recomputeResults, res)
		}
	}

	// Emit domain events ONLY when review_status == published.
	if reviewStatus == domain.ReviewStatusPublished {
		if err := p.emitPublishedEvents(ctx, adv.ID, source, cveIDs, recomputeResults); err != nil {
			return nil, err
		}
	}

	// Reload enriched advisory view for caller.
	enriched, err := p.advisories.GetByID(ctx, adv.ID)
	if err != nil {
		return nil, fmt.Errorf("reload advisory %s: %w", adv.ID, err)
	}
	if enriched.ReviewStatus != domain.ReviewStatusPublished && len(enriched.CVEIDs) == 0 {
		enriched.CVEIDs = cveIDs
	}
	enriched.Affected = pkgs
	enriched.References = refs

	return &IngestResult{
		Advisory:               enriched,
		Created:                created,
		Updated:                updated,
		Unchanged:              false,
		LinkedVulnerabilityIDs: linkedVulnIDs,
		LinkedCVEIDs:           cveIDs,
	}, nil
}

// ApproveReviewedAdvisory transitions a pending_review Advisory to published,
// links its CVEs (creating stub Vulnerabilities as needed), updates single-CVE
// affected_packages.vulnerability_id, recomputes Canonical Scores, and emits domain events.
func (p *Pipeline) ApproveReviewedAdvisory(ctx context.Context, advisoryID, reviewedByID uuid.UUID, note string) (*domain.Advisory, error) {
	existing, err := p.advisories.GetByID(ctx, advisoryID)
	if err != nil {
		return nil, err
	}
	if existing.ReviewStatus != domain.ReviewStatusPendingReview {
		return nil, fmt.Errorf("%w: advisory %s is in %s state, expected pending_review",
			domain.ErrConflict, advisoryID, existing.ReviewStatus)
	}

	source, err := p.sources.GetByID(ctx, existing.SourceID)
	if err != nil {
		return nil, fmt.Errorf("load source %s: %w", existing.SourceID, err)
	}

	updated, err := p.advisories.UpdateReviewStatus(ctx, advisoryID, domain.ReviewStatusPublished, reviewedByID, strings.TrimSpace(note))
	if err != nil {
		return nil, err
	}

	// Combine any existing linked CVEs with stored pending CVE IDs.
	candidateCVEs := append([]string(nil), existing.CVEIDs...)
	candidateCVEs = append(candidateCVEs, ExtractStoredCVEIDs(existing.RawPayload)...)
	cveIDs := NormalizeCVEIDs(candidateCVEs, false)

	linkedVulnIDs, err := p.ensureAndLinkVulnerabilities(ctx, updated.ID, cveIDs)
	if err != nil {
		return nil, err
	}

	// If single-CVE, backfill affected_packages.vulnerability_id.
	if len(linkedVulnIDs) == 1 {
		pkgs, err := p.advisories.ListAffectedPackagesByAdvisoryID(ctx, updated.ID)
		if err != nil {
			return nil, fmt.Errorf("list affected packages for approved advisory %s: %w", updated.ID, err)
		}
		if len(pkgs) > 0 {
			vid := linkedVulnIDs[0]
			for _, pkg := range pkgs {
				pkg.VulnerabilityID = &vid
			}
			if err := p.advisories.ReplaceAffectedPackages(ctx, updated.ID, pkgs); err != nil {
				return nil, fmt.Errorf("update affected packages for approved advisory %s: %w", updated.ID, err)
			}
		}
	}

	recomputeResults := make([]*RecomputeResult, 0, len(linkedVulnIDs))
	for _, vid := range linkedVulnIDs {
		res, err := p.RecomputeVulnerability(ctx, vid)
		if err != nil {
			return nil, err
		}
		recomputeResults = append(recomputeResults, res)
	}

	if err := p.emitPublishedEvents(ctx, updated.ID, source, cveIDs, recomputeResults); err != nil {
		return nil, err
	}

	enriched, err := p.advisories.GetByID(ctx, updated.ID)
	if err != nil {
		return nil, err
	}
	if err := p.hydrateAdvisoryChildren(ctx, enriched); err != nil {
		return nil, err
	}
	return enriched, nil
}

// RejectReviewedAdvisory transitions a pending_review Advisory to rejected without
// linking CVEs, recomputing Canonical Scores, or emitting publication events.
func (p *Pipeline) RejectReviewedAdvisory(ctx context.Context, advisoryID, reviewedByID uuid.UUID, note string) (*domain.Advisory, error) {
	existing, err := p.advisories.GetByID(ctx, advisoryID)
	if err != nil {
		return nil, err
	}
	if existing.ReviewStatus != domain.ReviewStatusPendingReview {
		return nil, fmt.Errorf("%w: advisory %s is in %s state, expected pending_review",
			domain.ErrConflict, advisoryID, existing.ReviewStatus)
	}

	rejected, err := p.advisories.UpdateReviewStatus(ctx, advisoryID, domain.ReviewStatusRejected, reviewedByID, strings.TrimSpace(note))
	if err != nil {
		return nil, err
	}
	if len(rejected.CVEIDs) == 0 {
		rejected.CVEIDs = ExtractStoredCVEIDs(rejected.RawPayload)
	}
	if err := p.hydrateAdvisoryChildren(ctx, rejected); err != nil {
		return nil, err
	}
	return rejected, nil
}

func (p *Pipeline) resolveSource(ctx context.Context, sourceID *uuid.UUID, sourceSlug string) (*domain.Source, error) {
	if sourceID != nil && *sourceID != uuid.Nil {
		src, err := p.sources.GetByID(ctx, *sourceID)
		if err != nil {
			return nil, fmt.Errorf("resolve source by id %s: %w", *sourceID, err)
		}
		return src, nil
	}
	slug := strings.TrimSpace(sourceSlug)
	if slug == "" {
		return nil, fmt.Errorf("%w: source_id or source_slug is required", domain.ErrInvalidInput)
	}
	src, err := p.sources.GetBySlug(ctx, slug)
	if err != nil {
		return nil, fmt.Errorf("resolve source by slug %q: %w", slug, err)
	}
	return src, nil
}

func (p *Pipeline) ensureAndLinkVulnerabilities(ctx context.Context, advisoryID uuid.UUID, cveIDs []string) ([]uuid.UUID, error) {
	vulnIDs := make([]uuid.UUID, 0, len(cveIDs))
	for _, cveID := range cveIDs {
		stub, err := p.vulnerabilities.EnsureStub(ctx, cveID)
		if err != nil {
			return nil, fmt.Errorf("ensure vulnerability stub %s: %w", cveID, err)
		}
		vulnIDs = append(vulnIDs, stub.ID)
	}
	if err := p.advisories.ReplaceVulnerabilityLinks(ctx, advisoryID, vulnIDs); err != nil {
		return nil, fmt.Errorf("replace vulnerability links for advisory %s: %w", advisoryID, err)
	}
	return vulnIDs, nil
}

func (p *Pipeline) resolveVulnerabilityIDsByCVEs(ctx context.Context, cveIDs []string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(cveIDs))
	for _, cveID := range cveIDs {
		v, err := p.vulnerabilities.GetByCVEID(ctx, cveID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return nil, err
		}
		ids = append(ids, v.ID)
	}
	return ids, nil
}

func (p *Pipeline) hydrateAdvisoryChildren(ctx context.Context, adv *domain.Advisory) error {
	pkgs, err := p.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
	if err != nil {
		return fmt.Errorf("load affected packages for advisory %s: %w", adv.ID, err)
	}
	refs, err := p.advisories.ListReferencesByAdvisoryID(ctx, adv.ID)
	if err != nil {
		return fmt.Errorf("load references for advisory %s: %w", adv.ID, err)
	}
	adv.Affected = pkgs
	adv.References = refs
	return nil
}

func (p *Pipeline) emitPublishedEvents(
	ctx context.Context,
	advisoryID uuid.UUID,
	source *domain.Source,
	cveIDs []string,
	recomputed []*RecomputeResult,
) error {
	if p.eventBus == nil {
		return nil
	}
	now := time.Now().UTC()
	if err := p.eventBus.Publish(ctx, domain.AdvisoryPublishedEvent{
		AdvisoryID: advisoryID,
		SourceID:   source.ID,
		SourceSlug: source.Slug,
		CVEIDs:     append([]string(nil), cveIDs...),
		IsPreCVE:   len(cveIDs) == 0,
		Timestamp:  now,
	}); err != nil {
		return fmt.Errorf("publish advisory.published event: %w", err)
	}

	for _, res := range recomputed {
		if res == nil || res.Vulnerability == nil {
			continue
		}
		if err := p.eventBus.Publish(ctx, domain.VulnerabilityUpdatedEvent{
			VulnerabilityID: res.Vulnerability.ID,
			CVEID:           res.Vulnerability.CVEID,
			SeverityChanged: res.SeverityChanged,
			KEVAdded:        res.KEVAdded,
			Timestamp:       now,
		}); err != nil {
			return fmt.Errorf("publish vulnerability.updated event for %s: %w", res.Vulnerability.CVEID, err)
		}
	}
	return nil
}

func buildAffectedPackages(advisoryID uuid.UUID, singleVulnID *uuid.UUID, inputs []AffectedPackageInput) []*domain.AffectedPackage {
	if len(inputs) == 0 {
		return nil
	}
	pkgs := make([]*domain.AffectedPackage, 0, len(inputs))
	for _, in := range inputs {
		pkgs = append(pkgs, &domain.AffectedPackage{
			AdvisoryID:            advisoryID,
			VulnerabilityID:       copyUUIDPtr(singleVulnID),
			VendorNorm:            in.VendorNorm,
			ProductNorm:           in.ProductNorm,
			CPE:                   in.CPE,
			PURL:                  in.PURL,
			Ecosystem:             in.Ecosystem,
			VersionScheme:         in.VersionScheme,
			VersionStart:          in.VersionStart,
			VersionStartInclusive: in.VersionStartInclusive,
			VersionEnd:            in.VersionEnd,
			VersionEndInclusive:   in.VersionEndInclusive,
			FixedVersion:          in.FixedVersion,
		})
	}
	return pkgs
}

func buildAdvisoryReferences(advisoryID uuid.UUID, inputs []ReferenceInput) []*domain.AdvisoryReference {
	if len(inputs) == 0 {
		return nil
	}
	refs := make([]*domain.AdvisoryReference, 0, len(inputs))
	for _, in := range inputs {
		refs = append(refs, &domain.AdvisoryReference{
			AdvisoryID: advisoryID,
			URL:        in.URL,
			RefType:    in.RefType,
			Label:      in.Label,
			Tags:       in.Tags,
		})
	}
	return refs
}

func uniqueUUIDs(groups ...[]uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{})
	out := make([]uuid.UUID, 0)
	for _, grp := range groups {
		for _, id := range grp {
			if id == uuid.Nil {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}
