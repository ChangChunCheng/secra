package grpctransport

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

// mapIntelError translates domain sentinel errors into gRPC status errors.
// Kept local to avoid conflicting with grpc/errors.go owned by M1-3.
func mapIntelError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, domain.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, domain.ErrConflict):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, domain.ErrForbidden):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, domain.ErrUnauthorized):
		return status.Error(codes.Unauthenticated, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

func pageRequestFromProto(p *secrav2.PageRequest) domain.PageRequest {
	if p == nil {
		return domain.PageRequest{}
	}
	return domain.PageRequest{
		Page:      int(p.GetPage()),
		PageSize:  int(p.GetPageSize()),
		PageToken: p.GetPageToken(),
	}
}

func pageResponseToProto(p domain.PageResult) *secrav2.PageResponse {
	return &secrav2.PageResponse{
		Page:          int32(p.Page),
		PageSize:      int32(p.PageSize),
		TotalCount:    p.TotalCount,
		TotalPages:    int32(p.TotalPages),
		NextPageToken: p.NextPageToken,
	}
}

func severityFromProto(s secrav2.Severity) domain.Severity {
	switch s {
	case secrav2.Severity_SEVERITY_CRITICAL:
		return domain.SeverityCritical
	case secrav2.Severity_SEVERITY_HIGH:
		return domain.SeverityHigh
	case secrav2.Severity_SEVERITY_MEDIUM:
		return domain.SeverityMedium
	case secrav2.Severity_SEVERITY_LOW:
		return domain.SeverityLow
	case secrav2.Severity_SEVERITY_INFO:
		return domain.SeverityInfo
	case secrav2.Severity_SEVERITY_UNKNOWN:
		return domain.SeverityUnknown
	default:
		return ""
	}
}

func severityToProto(s domain.Severity) secrav2.Severity {
	switch s {
	case domain.SeverityCritical:
		return secrav2.Severity_SEVERITY_CRITICAL
	case domain.SeverityHigh:
		return secrav2.Severity_SEVERITY_HIGH
	case domain.SeverityMedium:
		return secrav2.Severity_SEVERITY_MEDIUM
	case domain.SeverityLow:
		return secrav2.Severity_SEVERITY_LOW
	case domain.SeverityInfo:
		return secrav2.Severity_SEVERITY_INFO
	case domain.SeverityUnknown:
		return secrav2.Severity_SEVERITY_UNKNOWN
	default:
		return secrav2.Severity_SEVERITY_UNSPECIFIED
	}
}

func reviewStatusFromProto(s secrav2.ReviewStatus) domain.ReviewStatus {
	switch s {
	case secrav2.ReviewStatus_REVIEW_STATUS_PUBLISHED:
		return domain.ReviewStatusPublished
	case secrav2.ReviewStatus_REVIEW_STATUS_PENDING_REVIEW:
		return domain.ReviewStatusPendingReview
	case secrav2.ReviewStatus_REVIEW_STATUS_REJECTED:
		return domain.ReviewStatusRejected
	default:
		return ""
	}
}

func reviewStatusToProto(s domain.ReviewStatus) secrav2.ReviewStatus {
	switch s {
	case domain.ReviewStatusPublished:
		return secrav2.ReviewStatus_REVIEW_STATUS_PUBLISHED
	case domain.ReviewStatusPendingReview:
		return secrav2.ReviewStatus_REVIEW_STATUS_PENDING_REVIEW
	case domain.ReviewStatusRejected:
		return secrav2.ReviewStatus_REVIEW_STATUS_REJECTED
	default:
		return secrav2.ReviewStatus_REVIEW_STATUS_UNSPECIFIED
	}
}

func trustTierToProto(t domain.TrustTier) secrav2.TrustTier {
	switch t {
	case domain.TrustTierOfficial:
		return secrav2.TrustTier_TRUST_TIER_OFFICIAL
	case domain.TrustTierTrusted:
		return secrav2.TrustTier_TRUST_TIER_TRUSTED
	case domain.TrustTierReviewRequired:
		return secrav2.TrustTier_TRUST_TIER_REVIEW_REQUIRED
	default:
		return secrav2.TrustTier_TRUST_TIER_UNSPECIFIED
	}
}

func versionSchemeFromProto(s secrav2.VersionScheme) domain.VersionScheme {
	switch s {
	case secrav2.VersionScheme_VERSION_SCHEME_SEMVER:
		return domain.VersionSchemeSemver
	case secrav2.VersionScheme_VERSION_SCHEME_VENDOR:
		return domain.VersionSchemeVendor
	case secrav2.VersionScheme_VERSION_SCHEME_EXACT:
		return domain.VersionSchemeExact
	case secrav2.VersionScheme_VERSION_SCHEME_UNKNOWN:
		return domain.VersionSchemeUnknown
	default:
		return domain.VersionSchemeUnknown
	}
}

func versionSchemeToProto(s domain.VersionScheme) secrav2.VersionScheme {
	switch s {
	case domain.VersionSchemeSemver:
		return secrav2.VersionScheme_VERSION_SCHEME_SEMVER
	case domain.VersionSchemeVendor:
		return secrav2.VersionScheme_VERSION_SCHEME_VENDOR
	case domain.VersionSchemeExact:
		return secrav2.VersionScheme_VERSION_SCHEME_EXACT
	case domain.VersionSchemeUnknown:
		return secrav2.VersionScheme_VERSION_SCHEME_UNKNOWN
	default:
		return secrav2.VersionScheme_VERSION_SCHEME_UNSPECIFIED
	}
}

func triageStatusFromProto(s secrav2.TriageStatus) domain.TriageStatus {
	switch s {
	case secrav2.TriageStatus_TRIAGE_STATUS_NEW:
		return domain.TriageStatusNew
	case secrav2.TriageStatus_TRIAGE_STATUS_INVESTIGATING:
		return domain.TriageStatusInvestigating
	case secrav2.TriageStatus_TRIAGE_STATUS_MITIGATED:
		return domain.TriageStatusMitigated
	case secrav2.TriageStatus_TRIAGE_STATUS_IGNORED:
		return domain.TriageStatusIgnored
	default:
		return ""
	}
}

func triageStatusToProto(s domain.TriageStatus) secrav2.TriageStatus {
	switch s {
	case domain.TriageStatusNew:
		return secrav2.TriageStatus_TRIAGE_STATUS_NEW
	case domain.TriageStatusInvestigating:
		return secrav2.TriageStatus_TRIAGE_STATUS_INVESTIGATING
	case domain.TriageStatusMitigated:
		return secrav2.TriageStatus_TRIAGE_STATUS_MITIGATED
	case domain.TriageStatusIgnored:
		return secrav2.TriageStatus_TRIAGE_STATUS_IGNORED
	default:
		return secrav2.TriageStatus_TRIAGE_STATUS_UNSPECIFIED
	}
}

func matchConfidenceToProto(c domain.MatchConfidence) secrav2.MatchConfidence {
	switch c {
	case domain.MatchConfidenceConfirmedAffected:
		return secrav2.MatchConfidence_MATCH_CONFIDENCE_CONFIRMED_AFFECTED
	case domain.MatchConfidencePotential:
		return secrav2.MatchConfidence_MATCH_CONFIDENCE_POTENTIAL
	default:
		return secrav2.MatchConfidence_MATCH_CONFIDENCE_UNSPECIFIED
	}
}

func collectorRunStatusToProto(s domain.CollectorRunStatus) secrav2.CollectorRunStatus {
	switch s {
	case domain.CollectorRunRunning:
		return secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_RUNNING
	case domain.CollectorRunSucceeded:
		return secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_SUCCEEDED
	case domain.CollectorRunFailed:
		return secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_FAILED
	case domain.CollectorRunPartial:
		return secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_PARTIAL
	default:
		return secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_UNSPECIFIED
	}
}

func timestampPtrToProto(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}
	return timestamppb.New(t.UTC())
}

func timestampToProto(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t.UTC())
}

func timestampFromProto(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

func uuidPtrToString(id *uuid.UUID) string {
	if id == nil || *id == uuid.Nil {
		return ""
	}
	return id.String()
}

func parseOptionalIntelUUID(raw string) (*uuid.UUID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.ErrInvalidInput
	}
	return &id, nil
}

func copyFloat64Ptr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func affectedPackageToProto(p *domain.AffectedPackage) *secrav2.AffectedPackage {
	if p == nil {
		return nil
	}
	return &secrav2.AffectedPackage{
		Id:                    p.ID.String(),
		AdvisoryId:            p.AdvisoryID.String(),
		VulnerabilityId:       uuidPtrToString(p.VulnerabilityID),
		VendorNorm:            p.VendorNorm,
		ProductNorm:           p.ProductNorm,
		Cpe:                   p.CPE,
		Purl:                  p.PURL,
		Ecosystem:             p.Ecosystem,
		VersionScheme:         versionSchemeToProto(p.VersionScheme),
		VersionStart:          p.VersionStart,
		VersionStartInclusive: p.VersionStartInclusive,
		VersionEnd:            p.VersionEnd,
		VersionEndInclusive:   p.VersionEndInclusive,
		FixedVersion:          p.FixedVersion,
	}
}

func affectedPackagesFromProto(pkgs []*secrav2.AffectedPackage) []ingest.AffectedPackageInput {
	if len(pkgs) == 0 {
		return nil
	}
	out := make([]ingest.AffectedPackageInput, 0, len(pkgs))
	for _, p := range pkgs {
		if p == nil {
			continue
		}
		out = append(out, ingest.AffectedPackageInput{
			VendorNorm:            p.GetVendorNorm(),
			ProductNorm:           p.GetProductNorm(),
			CPE:                   p.GetCpe(),
			PURL:                  p.GetPurl(),
			Ecosystem:             p.GetEcosystem(),
			VersionScheme:         versionSchemeFromProto(p.GetVersionScheme()),
			VersionStart:          p.GetVersionStart(),
			VersionStartInclusive: p.GetVersionStartInclusive(),
			VersionEnd:            p.GetVersionEnd(),
			VersionEndInclusive:   p.GetVersionEndInclusive(),
			FixedVersion:          p.GetFixedVersion(),
		})
	}
	return out
}

func advisoryReferenceToProto(r *domain.AdvisoryReference) *secrav2.AdvisoryReference {
	if r == nil {
		return nil
	}
	source := r.Label
	if source == "" {
		source = r.RefType
	}
	return &secrav2.AdvisoryReference{
		Id:     r.ID.String(),
		Url:    r.URL,
		Source: source,
		Tags:   append([]string(nil), r.Tags...),
	}
}

func advisoryReferencesFromProto(refs []*secrav2.AdvisoryReference) []ingest.ReferenceInput {
	if len(refs) == 0 {
		return nil
	}
	out := make([]ingest.ReferenceInput, 0, len(refs))
	for _, r := range refs {
		if r == nil || strings.TrimSpace(r.GetUrl()) == "" {
			continue
		}
		out = append(out, ingest.ReferenceInput{
			URL:   r.GetUrl(),
			Label: r.GetSource(),
			Tags:  append([]string(nil), r.GetTags()...),
		})
	}
	return out
}

func advisoryToProto(a *domain.Advisory) *secrav2.Advisory {
	if a == nil {
		return nil
	}
	pkgs := make([]*secrav2.AffectedPackage, 0, len(a.Affected))
	for _, p := range a.Affected {
		pkgs = append(pkgs, affectedPackageToProto(p))
	}
	refs := make([]*secrav2.AdvisoryReference, 0, len(a.References))
	for _, r := range a.References {
		refs = append(refs, advisoryReferenceToProto(r))
	}

	return &secrav2.Advisory{
		Id:               a.ID.String(),
		SourceId:         a.SourceID.String(),
		SourceSlug:       a.SourceSlug,
		SourceName:       a.SourceName,
		ExternalId:       a.ExternalID,
		Region:           a.Region,
		Title:            a.Title,
		Summary:          a.Summary,
		ContentMarkdown:  a.ContentMarkdown,
		SourceUrl:        a.SourceURL,
		Severity:         severityToProto(a.Severity),
		CvssScore:        copyFloat64Ptr(a.CVSSScore),
		CvssVector:       a.CVSSVector,
		Remediation:      a.Remediation,
		TrustTier:        trustTierToProto(a.TrustTier),
		ReviewStatus:     reviewStatusToProto(a.ReviewStatus),
		ReviewReason:     a.ReviewNote,
		SubmittedByType:  string(a.SubmittedByType),
		SubmittedById:    uuidPtrToString(a.SubmittedByID),
		SubmittedByName:  a.SubmittedByName,
		ReviewedById:     uuidPtrToString(a.ReviewedByID),
		CveIds:           append([]string(nil), a.CVEIDs...),
		AffectedPackages: pkgs,
		References:       refs,
		Tags:             append([]string(nil), a.Tags...),
		PublishedAt:      timestampPtrToProto(a.PublishedAt),
		UpdatedAt:        timestampToProto(a.UpdatedAt),
		CreatedAt:        timestampToProto(a.CreatedAt),
	}
}

func kevSignalToProto(v *domain.Vulnerability) *secrav2.KEVSignal {
	if v == nil || !v.IsKEV {
		return nil
	}
	return &secrav2.KEVSignal{
		IsKev:                      v.IsKEV,
		DateAdded:                  timestampPtrToProto(v.KEVAddedDate),
		DueDate:                    timestampPtrToProto(v.KEVDueDate),
		KnownRansomwareCampaignUse: v.KEVRansomwareUse,
		RequiredAction:             v.KEVRequiredAction,
		Notes:                      v.KEVNotes,
	}
}

func vulnerabilityToProto(v *domain.Vulnerability) *secrav2.Vulnerability {
	if v == nil {
		return nil
	}
	return &secrav2.Vulnerability{
		Id:                       v.ID.String(),
		CveId:                    v.CVEID,
		Title:                    v.Title,
		Summary:                  v.Summary,
		CanonicalSeverity:        severityToProto(v.CanonicalSeverity),
		CanonicalCvssScore:       copyFloat64Ptr(v.CanonicalCVSSScore),
		CanonicalCvssVector:      v.CanonicalCVSSVector,
		CanonicalScoreSourceId:   uuidPtrToString(v.CanonicalScoreSourceID),
		CanonicalScoreSourceSlug: v.CanonicalScoreSourceSlug,
		IsKev:                    v.IsKEV,
		KevSignal:                kevSignalToProto(v),
		EpssScore:                copyFloat64Ptr(v.EPSSScore),
		EpssPercentile:           copyFloat64Ptr(v.EPSSPercentile),
		Cwes:                     append([]string(nil), v.CWEs...),
		Regions:                  append([]string(nil), v.Regions...),
		SourceSlugs:              append([]string(nil), v.SourceSlugs...),
		AdvisoryCount:            int32(v.AdvisoryCount),
		TeamExposureCount:        int32(v.TeamExposureCount),
		TeamTriageStatus:         triageStatusToProto(v.TeamTriageStatus),
		PublishedAt:              timestampPtrToProto(v.PublishedAt),
		ModifiedAt:               timestampPtrToProto(v.ModifiedAt),
	}
}

func sourceScoreEntryToProto(e *domain.SourceScoreEntry) *secrav2.SourceScoreEntry {
	if e == nil {
		return nil
	}
	return &secrav2.SourceScoreEntry{
		SourceId:     e.SourceID.String(),
		SourceSlug:   e.SourceSlug,
		SourceName:   e.SourceName,
		Region:       e.Region,
		PriorityRank: int32(e.PriorityRank),
		AdvisoryId:   e.AdvisoryID.String(),
		ExternalId:   e.ExternalID,
		Severity:     severityToProto(e.Severity),
		CvssScore:    copyFloat64Ptr(e.CVSSScore),
		CvssVector:   e.CVSSVector,
		IsCanonical:  e.IsCanonical,
		PublishedAt:  timestampPtrToProto(e.PublishedAt),
	}
}

func exposureViewToProto(e *domain.ExposureView) *secrav2.Exposure {
	if e == nil {
		return nil
	}
	return &secrav2.Exposure{
		Id:              e.ID.String(),
		TeamId:          e.TeamID.String(),
		AssetId:         e.AssetID.String(),
		AssetName:       e.AssetName,
		AssetVersion:    e.AssetVersion,
		VulnerabilityId: uuidPtrToString(e.VulnerabilityID),
		CveId:           e.CVEID,
		AdvisoryId:      uuidPtrToString(e.AdvisoryID),
		AdvisoryTitle:   e.AdvisoryTitle,
		Severity:        severityToProto(e.Severity),
		CvssScore:       copyFloat64Ptr(e.CVSSScore),
		IsKev:           e.IsKEV,
		MatchConfidence: matchConfidenceToProto(e.MatchConfidence),
		MatchedReason:   e.MatchedReason,
		TriageStatus:    triageStatusToProto(e.TriageStatus),
		FirstDetectedAt: timestampToProto(e.FirstDetectedAt),
		LastEvaluatedAt: timestampToProto(e.LastEvaluatedAt),
	}
}

func triageRecordToProto(r *domain.TriageRecord) *secrav2.TriageRecord {
	if r == nil {
		return nil
	}
	return &secrav2.TriageRecord{
		Id:              r.ID.String(),
		TeamId:          r.TeamID.String(),
		VulnerabilityId: uuidPtrToString(r.VulnerabilityID),
		AdvisoryId:      uuidPtrToString(r.AdvisoryID),
		Status:          triageStatusToProto(r.Status),
		UpdatedById:     uuidPtrToString(r.UpdatedByID),
		UpdatedByName:   r.UpdatedByName,
		UpdatedAt:       timestampToProto(r.UpdatedAt),
	}
}

func triageNoteToProto(n *domain.TriageNote) *secrav2.TriageNote {
	if n == nil {
		return nil
	}
	return &secrav2.TriageNote{
		Id:             n.ID.String(),
		TriageRecordId: n.TriageRecordID.String(),
		AuthorType:     string(n.AuthorType),
		AuthorId:       uuidPtrToString(n.AuthorID),
		AuthorName:     n.AuthorName,
		BodyMarkdown:   n.BodyMarkdown,
		CreatedAt:      timestampToProto(n.CreatedAt),
	}
}

func cveDossierToProto(d *domain.CVEDossier) *secrav2.CVEDossier {
	if d == nil {
		return nil
	}
	scores := make([]*secrav2.SourceScoreEntry, 0, len(d.ScoreMatrix))
	for _, s := range d.ScoreMatrix {
		scores = append(scores, sourceScoreEntryToProto(s))
	}
	advs := make([]*secrav2.Advisory, 0, len(d.Advisories))
	for _, a := range d.Advisories {
		advs = append(advs, advisoryToProto(a))
	}
	pkgs := make([]*secrav2.AffectedPackage, 0, len(d.AffectedPackages))
	for _, p := range d.AffectedPackages {
		pkgs = append(pkgs, affectedPackageToProto(p))
	}
	refs := make([]*secrav2.AdvisoryReference, 0, len(d.References))
	for _, r := range d.References {
		refs = append(refs, advisoryReferenceToProto(r))
	}
	exps := make([]*secrav2.Exposure, 0, len(d.Exposures))
	for _, e := range d.Exposures {
		exps = append(exps, exposureViewToProto(e))
	}
	notes := make([]*secrav2.TriageNote, 0, len(d.TriageNotes))
	for _, n := range d.TriageNotes {
		notes = append(notes, triageNoteToProto(n))
	}

	var epssScore, epssPercentile *float64
	if d.Vulnerability != nil {
		epssScore = copyFloat64Ptr(d.Vulnerability.EPSSScore)
		epssPercentile = copyFloat64Ptr(d.Vulnerability.EPSSPercentile)
	}

	return &secrav2.CVEDossier{
		Vulnerability:    vulnerabilityToProto(d.Vulnerability),
		ScoreMatrix:      scores,
		Advisories:       advs,
		AffectedPackages: pkgs,
		References:       refs,
		KevSignal:        kevSignalToProto(d.Vulnerability),
		EpssScore:        epssScore,
		EpssPercentile:   epssPercentile,
		Exposures:        exps,
		TriageRecord:     triageRecordToProto(d.TriageRecord),
		TriageNotes:      notes,
	}
}

func collectorHealthToProto(c *domain.CollectorHealthSummary) *secrav2.CollectorHealthSummary {
	if c == nil {
		return nil
	}
	return &secrav2.CollectorHealthSummary{
		SourceId:      c.SourceID.String(),
		SourceSlug:    c.SourceSlug,
		SourceName:    c.SourceName,
		Region:        c.Region,
		Enabled:       c.Enabled,
		LastStatus:    collectorRunStatusToProto(c.LastStatus),
		LastSuccessAt: timestampPtrToProto(c.LastSuccessAt),
		LastError:     c.LastError,
	}
}

func dashboardStatsToProto(s *domain.DashboardStats) *secrav2.DashboardStats {
	if s == nil {
		return nil
	}
	recent := make([]*secrav2.Advisory, 0, len(s.RecentAdvisories))
	for _, a := range s.RecentAdvisories {
		recent = append(recent, advisoryToProto(a))
	}
	health := make([]*secrav2.CollectorHealthSummary, 0, len(s.CollectorHealth))
	for _, h := range s.CollectorHealth {
		health = append(health, collectorHealthToProto(h))
	}
	return &secrav2.DashboardStats{
		TotalVulnerabilities:       s.TotalVulnerabilities,
		CriticalCount:              s.CriticalCount,
		HighCount:                  s.HighCount,
		KevCount:                   s.KEVCount,
		PreCveAdvisoryCount:        s.PreCVEAdvisoryCount,
		PendingReviewCount:         s.PendingReviewCount,
		TeamExposureCount:          s.TeamExposureCount,
		TeamConfirmedExposureCount: s.TeamConfirmedExposureCount,
		RecentAdvisories:           recent,
		CollectorHealth:            health,
	}
}
