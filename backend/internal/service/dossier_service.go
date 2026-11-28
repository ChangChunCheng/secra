package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const defaultDossierSourcePriority = 30

// DossierServiceDeps wires repositories required by DossierService.
type DossierServiceDeps struct {
	Vulnerabilities domain.VulnerabilityRepository
	Advisories      domain.AdvisoryRepository
	Sources         domain.SourceRepository  // optional; used to backfill source metadata if omitted by repo
	Exposures       domain.ExposureRepository // optional; required for Team-scoped Exposure enrichment
	Triage          domain.TriageRepository   // optional; required for Team-scoped TriageRecord & TriageNotes
}

// DossierService assembles consolidated, cross-source CVE Dossiers and implements DossierBuilder
// so it can be plugged directly into VulnerabilityService.SetDossierBuilder.
type DossierService struct {
	vulnerabilities domain.VulnerabilityRepository
	advisories      domain.AdvisoryRepository
	sources         domain.SourceRepository
	exposures       domain.ExposureRepository
	triage          domain.TriageRepository
}

// Compile-time check that DossierService satisfies VulnerabilityService's DossierBuilder seam.
var _ DossierBuilder = (*DossierService)(nil)

// NewDossierService creates a consolidated CVE Dossier assembler.
func NewDossierService(deps DossierServiceDeps) *DossierService {
	return &DossierService{
		vulnerabilities: deps.Vulnerabilities,
		advisories:      deps.Advisories,
		sources:         deps.Sources,
		exposures:       deps.Exposures,
		triage:          deps.Triage,
	}
}

// GetCVEDossier returns the consolidated cross-source Dossier for a canonical Vulnerability
// identified by CVE ID (case-insensitive) or UUID, optionally enriched with Team Exposures
// and Team Triage history.
func (s *DossierService) GetCVEDossier(ctx context.Context, cveIDOrUUID string, teamID *uuid.UUID) (*domain.CVEDossier, error) {
	return s.BuildCVEDossier(ctx, cveIDOrUUID, teamID)
}

// BuildCVEDossier implements DossierBuilder.
func (s *DossierService) BuildCVEDossier(ctx context.Context, idOrCVEID string, teamID *uuid.UUID) (*domain.CVEDossier, error) {
	if s == nil || s.vulnerabilities == nil {
		return nil, fmt.Errorf("%w: vulnerability repository is required", domain.ErrInvalidInput)
	}

	key := strings.TrimSpace(idOrCVEID)
	if key == "" {
		return nil, fmt.Errorf("%w: cve_id or vulnerability id is required", domain.ErrInvalidInput)
	}

	vuln, err := s.vulnerabilities.GetByIDOrCVEID(ctx, key)
	if err != nil {
		return nil, err
	}
	if vuln.CWEs == nil {
		vuln.CWEs = []string{}
	}

	publishedAdvisories := make([]*domain.Advisory, 0)
	publishedIDSet := make(map[uuid.UUID]struct{})
	scoreMatrix := make([]*domain.SourceScoreEntry, 0)
	affectedPkgs := make([]*domain.AffectedPackage, 0)
	refs := make([]*domain.AdvisoryReference, 0)

	if s.advisories != nil {
		allLinked, err := s.advisories.ListByVulnerabilityID(ctx, vuln.ID)
		if err != nil {
			return nil, fmt.Errorf("list advisories for dossier: %w", err)
		}

		for _, adv := range allLinked {
			if adv == nil || adv.ReviewStatus != domain.ReviewStatusPublished {
				continue
			}
			publishedAdvisories = append(publishedAdvisories, adv)
			publishedIDSet[adv.ID] = struct{}{}
		}

		if err := s.backfillSourceMetadata(ctx, publishedAdvisories); err != nil {
			return nil, err
		}

		// Order cross-region/vendor timeline chronologically: published_at ASC, then priority_rank ASC.
		sortAdvisoriesTimeline(publishedAdvisories)

		// Identify the deterministic Canonical Score winner and build the priority-sorted comparison matrix.
		canonicalWinner := ingest.SelectCanonicalScoreAdvisory(publishedAdvisories)
		scoreMatrix = buildScoreMatrix(publishedAdvisories, canonicalWinner)

		// Enrich canonical Vulnerability summary metadata when not populated by repository joins.
		enrichVulnerabilityMetadataFromAdvisories(vuln, publishedAdvisories, canonicalWinner)

		rawPkgs, err := s.advisories.ListAffectedPackagesByVulnerabilityID(ctx, vuln.ID)
		if err != nil {
			return nil, fmt.Errorf("list affected packages for dossier: %w", err)
		}
		affectedPkgs = deduplicateAffectedPackages(filterPackagesByPublished(rawPkgs, publishedIDSet))

		rawRefs, err := s.advisories.ListReferencesByVulnerabilityID(ctx, vuln.ID)
		if err != nil {
			return nil, fmt.Errorf("list references for dossier: %w", err)
		}
		refs = deduplicateReferences(filterReferencesByPublished(rawRefs, publishedIDSet))
	}

	dossier := &domain.CVEDossier{
		Vulnerability:    vuln,
		ScoreMatrix:      scoreMatrix,
		Advisories:       publishedAdvisories,
		AffectedPackages: affectedPkgs,
		References:       refs,
	}

	if teamID != nil && *teamID != uuid.Nil {
		if s.exposures != nil {
			exps, err := s.exposures.ListByVulnerabilityAndTeam(ctx, *teamID, vuln.ID)
			if err != nil {
				return nil, fmt.Errorf("list exposures for dossier: %w", err)
			}
			if exps == nil {
				exps = []*domain.ExposureView{}
			}
			dossier.Exposures = exps
			vuln.TeamExposureCount = len(exps)
		}

		if s.triage != nil {
			rec, err := s.triage.GetByVulnerability(ctx, *teamID, vuln.ID)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("load triage record for dossier: %w", err)
			}
			if rec != nil {
				dossier.TriageRecord = rec
				vuln.TeamTriageStatus = rec.Status

				notes, err := s.loadAllTriageNotes(ctx, rec.ID)
				if err != nil {
					return nil, fmt.Errorf("list triage notes for dossier: %w", err)
				}
				dossier.TriageNotes = notes
			}
		}
	}

	return dossier, nil
}

func (s *DossierService) backfillSourceMetadata(ctx context.Context, advisories []*domain.Advisory) error {
	if s.sources == nil || len(advisories) == 0 {
		return nil
	}

	cache := make(map[uuid.UUID]*domain.Source)
	for _, adv := range advisories {
		if adv == nil {
			continue
		}
		if adv.SourceSlug != "" && adv.SourceName != "" && adv.SourcePriority > 0 {
			continue
		}
		src, ok := cache[adv.SourceID]
		if !ok {
			fetched, err := s.sources.GetByID(ctx, adv.SourceID)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					cache[adv.SourceID] = nil
					continue
				}
				return fmt.Errorf("load source %s for dossier: %w", adv.SourceID, err)
			}
			cache[adv.SourceID] = fetched
			src = fetched
		}
		if src == nil {
			continue
		}
		if adv.SourceSlug == "" {
			adv.SourceSlug = src.Slug
		}
		if adv.SourceName == "" {
			adv.SourceName = src.Name
		}
		if adv.SourcePriority <= 0 {
			adv.SourcePriority = src.PriorityRank
		}
		if adv.Region == "" {
			adv.Region = src.Region
		}
	}
	return nil
}

func (s *DossierService) loadAllTriageNotes(ctx context.Context, triageRecordID uuid.UUID) ([]*domain.TriageNote, error) {
	all := make([]*domain.TriageNote, 0)
	for pageNum := 1; ; pageNum++ {
		batch, total, err := s.triage.ListNotes(ctx, triageRecordID, domain.PageRequest{
			Page:     pageNum,
			PageSize: domain.MaxPageSize,
		})
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) == 0 || int64(len(all)) >= total || len(batch) < domain.MaxPageSize {
			break
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID.String() < all[j].ID.String()
	})
	return all, nil
}

func normalizeSourcePriority(priority int) int {
	if priority <= 0 {
		return defaultDossierSourcePriority
	}
	return priority
}

// sortAdvisoriesTimeline orders Advisories chronologically for the cross-region/vendor timeline:
// published_at ASC (non-nil before nil), then source priority_rank ASC, then created_at ASC.
func sortAdvisoriesTimeline(advisories []*domain.Advisory) {
	sort.Slice(advisories, func(i, j int) bool {
		a, b := advisories[i], advisories[j]
		if cmp := compareTimePtrAsc(a.PublishedAt, b.PublishedAt); cmp != 0 {
			return cmp < 0
		}
		pa, pb := normalizeSourcePriority(a.SourcePriority), normalizeSourcePriority(b.SourcePriority)
		if pa != pb {
			return pa < pb
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		if a.SourceSlug != b.SourceSlug {
			return a.SourceSlug < b.SourceSlug
		}
		if a.ExternalID != b.ExternalID {
			return a.ExternalID < b.ExternalID
		}
		return a.ID.String() < b.ID.String()
	})
}

// buildScoreMatrix builds the Per-Source Score Comparison Matrix sorted by priority_rank ASC,
// marking the deterministic Canonical Score winner with IsCanonical=true.
func buildScoreMatrix(advisories []*domain.Advisory, canonicalWinner *domain.Advisory) []*domain.SourceScoreEntry {
	matrix := make([]*domain.SourceScoreEntry, 0, len(advisories))
	for _, adv := range advisories {
		if adv == nil {
			continue
		}
		var cvssCopy *float64
		if adv.CVSSScore != nil {
			v := *adv.CVSSScore
			cvssCopy = &v
		}
		var pubCopy *time.Time
		if adv.PublishedAt != nil {
			t := adv.PublishedAt.UTC()
			pubCopy = &t
		}
		isCanonical := canonicalWinner != nil && adv.ID == canonicalWinner.ID
		matrix = append(matrix, &domain.SourceScoreEntry{
			SourceID:     adv.SourceID,
			SourceSlug:   adv.SourceSlug,
			SourceName:   adv.SourceName,
			Region:       adv.Region,
			PriorityRank: normalizeSourcePriority(adv.SourcePriority),
			AdvisoryID:   adv.ID,
			ExternalID:   adv.ExternalID,
			Severity:     adv.Severity,
			CVSSScore:    cvssCopy,
			CVSSVector:   adv.CVSSVector,
			IsCanonical:  isCanonical,
			PublishedAt:  pubCopy,
		})
	}

	sort.Slice(matrix, func(i, j int) bool {
		a, b := matrix[i], matrix[j]
		if a.PriorityRank != b.PriorityRank {
			return a.PriorityRank < b.PriorityRank
		}
		if a.IsCanonical != b.IsCanonical {
			return a.IsCanonical
		}
		if cmp := compareTimePtrAsc(a.PublishedAt, b.PublishedAt); cmp != 0 {
			return cmp < 0
		}
		if a.SourceSlug != b.SourceSlug {
			return a.SourceSlug < b.SourceSlug
		}
		if a.ExternalID != b.ExternalID {
			return a.ExternalID < b.ExternalID
		}
		return a.AdvisoryID.String() < b.AdvisoryID.String()
	})

	return matrix
}

func enrichVulnerabilityMetadataFromAdvisories(
	vuln *domain.Vulnerability,
	published []*domain.Advisory,
	canonicalWinner *domain.Advisory,
) {
	if vuln == nil {
		return
	}
	if vuln.CanonicalScoreSourceSlug == "" && canonicalWinner != nil {
		vuln.CanonicalScoreSourceSlug = canonicalWinner.SourceSlug
	}
	if len(published) == 0 {
		if vuln.Regions == nil {
			vuln.Regions = []string{}
		}
		if vuln.SourceSlugs == nil {
			vuln.SourceSlugs = []string{}
		}
		return
	}

	regionSet := make(map[string]struct{}, len(published))
	slugSet := make(map[string]struct{}, len(published))
	for _, adv := range published {
		if adv.Region != "" {
			regionSet[adv.Region] = struct{}{}
		}
		if adv.SourceSlug != "" {
			slugSet[adv.SourceSlug] = struct{}{}
		}
	}

	if len(vuln.Regions) == 0 && len(regionSet) > 0 {
		vuln.Regions = sortedStringKeys(regionSet)
	}
	if len(vuln.SourceSlugs) == 0 && len(slugSet) > 0 {
		vuln.SourceSlugs = sortedStringKeys(slugSet)
	}
	if vuln.AdvisoryCount == 0 {
		vuln.AdvisoryCount = len(published)
	}
}

func filterPackagesByPublished(pkgs []*domain.AffectedPackage, publishedIDs map[uuid.UUID]struct{}) []*domain.AffectedPackage {
	if len(pkgs) == 0 {
		return nil
	}
	if len(publishedIDs) == 0 {
		return pkgs
	}
	out := make([]*domain.AffectedPackage, 0, len(pkgs))
	for _, pkg := range pkgs {
		if pkg == nil {
			continue
		}
		if pkg.AdvisoryID == uuid.Nil {
			out = append(out, pkg)
			continue
		}
		if _, ok := publishedIDs[pkg.AdvisoryID]; ok {
			out = append(out, pkg)
		}
	}
	return out
}

func filterReferencesByPublished(refs []*domain.AdvisoryReference, publishedIDs map[uuid.UUID]struct{}) []*domain.AdvisoryReference {
	if len(refs) == 0 {
		return nil
	}
	if len(publishedIDs) == 0 {
		return refs
	}
	out := make([]*domain.AdvisoryReference, 0, len(refs))
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		if ref.AdvisoryID == uuid.Nil {
			out = append(out, ref)
			continue
		}
		if _, ok := publishedIDs[ref.AdvisoryID]; ok {
			out = append(out, ref)
		}
	}
	return out
}

type affectedPackageRangeKey struct {
	vendor         string
	product        string
	ecosystem      string
	scheme         domain.VersionScheme
	start          string
	startInclusive bool
	end            string
	endInclusive   bool
}

// deduplicateAffectedPackages merges & deduplicates AffectedPackages across linked advisories.
// Packages with identical normalized product/version ranges merge non-conflicting metadata
// (CPE, PURL, FixedVersion), while conflicting CPE/PURL/FixedVersion entries remain distinct.
func deduplicateAffectedPackages(pkgs []*domain.AffectedPackage) []*domain.AffectedPackage {
	if len(pkgs) == 0 {
		return []*domain.AffectedPackage{}
	}

	buckets := make(map[affectedPackageRangeKey][]*domain.AffectedPackage, len(pkgs))
	out := make([]*domain.AffectedPackage, 0, len(pkgs))

	for _, raw := range pkgs {
		if raw == nil {
			continue
		}
		cp := *raw
		cp.VendorNorm = strings.ToLower(strings.TrimSpace(cp.VendorNorm))
		cp.ProductNorm = strings.ToLower(strings.TrimSpace(cp.ProductNorm))
		cp.Ecosystem = strings.ToLower(strings.TrimSpace(cp.Ecosystem))
		cp.CPE = strings.TrimSpace(cp.CPE)
		cp.PURL = strings.TrimSpace(cp.PURL)
		cp.VersionStart = strings.TrimSpace(cp.VersionStart)
		cp.VersionEnd = strings.TrimSpace(cp.VersionEnd)
		cp.FixedVersion = strings.TrimSpace(cp.FixedVersion)
		if cp.VersionScheme == "" {
			cp.VersionScheme = domain.VersionSchemeUnknown
		}

		key := affectedPackageRangeKey{
			vendor:         cp.VendorNorm,
			product:        cp.ProductNorm,
			ecosystem:      cp.Ecosystem,
			scheme:         cp.VersionScheme,
			start:          cp.VersionStart,
			startInclusive: cp.VersionStartInclusive,
			end:            cp.VersionEnd,
			endInclusive:   cp.VersionEndInclusive,
		}

		merged := false
		for _, existing := range buckets[key] {
			if canMergeAffectedPackage(existing, &cp) {
				mergeAffectedPackageInto(existing, &cp)
				merged = true
				break
			}
		}
		if !merged {
			entry := &cp
			buckets[key] = append(buckets[key], entry)
			out = append(out, entry)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.VendorNorm != b.VendorNorm {
			return a.VendorNorm < b.VendorNorm
		}
		if a.ProductNorm != b.ProductNorm {
			return a.ProductNorm < b.ProductNorm
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.VersionStart != b.VersionStart {
			return a.VersionStart < b.VersionStart
		}
		if a.VersionEnd != b.VersionEnd {
			return a.VersionEnd < b.VersionEnd
		}
		if a.FixedVersion != b.FixedVersion {
			return a.FixedVersion < b.FixedVersion
		}
		if a.CPE != b.CPE {
			return a.CPE < b.CPE
		}
		return a.PURL < b.PURL
	})

	return out
}

func canMergeAffectedPackage(a, b *domain.AffectedPackage) bool {
	if a.CPE != "" && b.CPE != "" && !strings.EqualFold(a.CPE, b.CPE) {
		return false
	}
	if a.PURL != "" && b.PURL != "" && !strings.EqualFold(a.PURL, b.PURL) {
		return false
	}
	if a.FixedVersion != "" && b.FixedVersion != "" && a.FixedVersion != b.FixedVersion {
		return false
	}
	return true
}

func mergeAffectedPackageInto(dst, src *domain.AffectedPackage) {
	if dst.CPE == "" && src.CPE != "" {
		dst.CPE = src.CPE
	}
	if dst.PURL == "" && src.PURL != "" {
		dst.PURL = src.PURL
	}
	if dst.FixedVersion == "" && src.FixedVersion != "" {
		dst.FixedVersion = src.FixedVersion
	}
}

// deduplicateReferences merges & deduplicates AdvisoryReferences by normalized URL,
// preserving non-empty RefType/Label and computing the sorted union of Tags.
func deduplicateReferences(refs []*domain.AdvisoryReference) []*domain.AdvisoryReference {
	if len(refs) == 0 {
		return []*domain.AdvisoryReference{}
	}

	type mergedRef struct {
		ref    *domain.AdvisoryReference
		norm   string
		tagSet map[string]struct{}
	}

	byNorm := make(map[string]*mergedRef, len(refs))
	ordered := make([]*mergedRef, 0, len(refs))

	for _, raw := range refs {
		if raw == nil {
			continue
		}
		rawURL := strings.TrimSpace(raw.URL)
		if rawURL == "" {
			continue
		}
		norm := NormalizeReferenceURL(rawURL)
		if norm == "" {
			continue
		}

		existing, ok := byNorm[norm]
		if !ok {
			cp := *raw
			cp.URL = rawURL
			cp.RefType = strings.TrimSpace(cp.RefType)
			cp.Label = strings.TrimSpace(cp.Label)
			tagSet := make(map[string]struct{}, len(cp.Tags))
			for _, tag := range cp.Tags {
				if t := strings.TrimSpace(tag); t != "" {
					tagSet[t] = struct{}{}
				}
			}
			m := &mergedRef{ref: &cp, norm: norm, tagSet: tagSet}
			byNorm[norm] = m
			ordered = append(ordered, m)
			continue
		}

		if existing.ref.RefType == "" && strings.TrimSpace(raw.RefType) != "" {
			existing.ref.RefType = strings.TrimSpace(raw.RefType)
		}
		if existing.ref.Label == "" && strings.TrimSpace(raw.Label) != "" {
			existing.ref.Label = strings.TrimSpace(raw.Label)
		}
		for _, tag := range raw.Tags {
			if t := strings.TrimSpace(tag); t != "" {
				existing.tagSet[t] = struct{}{}
			}
		}
	}

	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].norm < ordered[j].norm
	})

	out := make([]*domain.AdvisoryReference, 0, len(ordered))
	for _, m := range ordered {
		m.ref.Tags = sortedStringKeys(m.tagSet)
		out = append(out, m.ref)
	}
	return out
}

// NormalizeReferenceURL canonicalizes a citation URL for cross-advisory deduplication:
// lowercases scheme and host, removes default ports (:80/:443), trims trailing path slashes,
// and canonicalizes query parameters.
func NormalizeReferenceURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.ToLower(strings.TrimRight(trimmed, "/"))
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		parsed.Host = host + ":" + port
	} else {
		parsed.Host = host
	}

	parsed.Path = strings.TrimRight(parsed.Path, "/")
	if parsed.RawQuery != "" {
		parsed.RawQuery = parsed.Query().Encode()
	}
	if parsed.Fragment == "" {
		parsed.ForceQuery = false
	}
	return parsed.String()
}

func compareTimePtrAsc(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a != nil && b == nil:
		return -1 // non-nil timestamps sort before missing timestamps
	case a == nil && b != nil:
		return 1
	case a.Before(*b):
		return -1
	case a.After(*b):
		return 1
	default:
		return 0
	}
}

func sortedStringKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
