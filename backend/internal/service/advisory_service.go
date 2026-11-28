package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

// Actor captures the authenticated caller identity (User, Agent via Scoped API Token, or System).
// gRPC handlers extract Actor via a pluggable ActorFromContext hook wired by cmd/server.
type Actor struct {
	UserID   uuid.UUID
	Username string
	Type     domain.ActorType
	OrgRole  domain.OrgRole
	TokenID  *uuid.UUID
	Scopes   []string
	IsToken  bool
}

// IsAuthenticated reports whether the Actor represents an authenticated caller.
func (a Actor) IsAuthenticated() bool {
	return a.UserID != uuid.Nil || a.Type == domain.ActorTypeSystem || len(a.Scopes) > 0
}

// HasScope reports whether the Actor holds the requested Scoped API Token scope (or admin).
func (a Actor) HasScope(scope string) bool {
	for _, s := range a.Scopes {
		if s == scope || s == domain.ScopeAdmin {
			return true
		}
	}
	return false
}

// IsAgentOrToken reports whether the Actor is authenticated via a Scoped API Token or Agent identity.
func (a Actor) IsAgentOrToken() bool {
	return a.IsToken || a.Type == domain.ActorTypeAgent || a.TokenID != nil
}

// CanReviewAdvisories reports whether the Actor may approve or reject Review Queue entries.
func (a Actor) CanReviewAdvisories() bool {
	if !a.IsAuthenticated() {
		return false
	}
	if a.IsAgentOrToken() {
		return a.HasScope(domain.ScopeAdmin)
	}
	return a.OrgRole == domain.OrgRoleAdmin ||
		a.OrgRole == domain.OrgRoleAnalyst ||
		a.Type == domain.ActorTypeSystem
}

// CanWriteTriage reports whether the Actor may update Triage Status or record Triage Notes.
func (a Actor) CanWriteTriage() bool {
	if !a.IsAuthenticated() {
		return false
	}
	if a.IsAgentOrToken() {
		return a.HasScope(domain.ScopeTriageWrite)
	}
	return true
}

// ResolveSubmissionTrust deterministically resolves Trust Tier, Review Status, target Source slug,
// and SubmittedByType from the caller's role or Scoped API Token scopes.
func ResolveSubmissionTrust(actor Actor) (domain.TrustTier, domain.ReviewStatus, string, domain.SubmittedByType, error) {
	if !actor.IsAuthenticated() {
		return "", "", "", "", domain.ErrUnauthorized
	}

	if actor.IsAgentOrToken() {
		if actor.HasScope(domain.ScopeIngestPublish) {
			return domain.TrustTierTrusted, domain.ReviewStatusPublished, "agent", domain.SubmittedByAgent, nil
		}
		if actor.HasScope(domain.ScopeIngestSubmit) {
			return domain.TrustTierReviewRequired, domain.ReviewStatusPendingReview, "agent", domain.SubmittedByAgent, nil
		}
		return "", "", "", "", fmt.Errorf("%w: token lacks ingest:submit or ingest:publish scope", domain.ErrForbidden)
	}

	submittedBy := domain.SubmittedByUser
	if actor.Type == domain.ActorTypeSystem {
		submittedBy = domain.SubmittedBySystem
	}

	if actor.OrgRole == domain.OrgRoleAdmin ||
		actor.OrgRole == domain.OrgRoleAnalyst ||
		actor.Type == domain.ActorTypeSystem ||
		actor.HasScope(domain.ScopeIngestPublish) {
		return domain.TrustTierTrusted, domain.ReviewStatusPublished, "manual", submittedBy, nil
	}
	if actor.OrgRole == domain.OrgRoleMember || actor.HasScope(domain.ScopeIngestSubmit) {
		return domain.TrustTierReviewRequired, domain.ReviewStatusPendingReview, "manual", submittedBy, nil
	}

	return "", "", "", "", fmt.Errorf("%w: caller is not authorized to submit advisories", domain.ErrForbidden)
}

// SubmitAdvisoryInput carries a structured User or Agent Advisory submission.
type SubmitAdvisoryInput struct {
	ExternalID       string
	Title            string
	Summary          string
	ContentMarkdown  string
	RawPayload       json.RawMessage
	SourceURL        string
	Region           string
	CVEIDs           []string
	CWEs             []string
	AffectedPackages []ingest.AffectedPackageInput
	References       []ingest.ReferenceInput
	Severity         domain.Severity
	CVSSScore        *float64
	CVSSVector       string
	Remediation      string
	Tags             []string
	PublishedAt      *time.Time
}

// AdvisoryService coordinates Advisory listing, inspection, Trust Tier submission,
// and Analyst/Admin Review Queue approvals/rejections.
type AdvisoryService struct {
	pipeline   *ingest.Pipeline
	advisories domain.AdvisoryRepository
	auditLogs  domain.AuditLogRepository // optional
}

// NewAdvisoryService creates an AdvisoryService backed by the ingestion Pipeline and repositories.
func NewAdvisoryService(
	pipeline *ingest.Pipeline,
	advisories domain.AdvisoryRepository,
	auditLogs domain.AuditLogRepository,
) *AdvisoryService {
	return &AdvisoryService{
		pipeline:   pipeline,
		advisories: advisories,
		auditLogs:  auditLogs,
	}
}

// ListAdvisories lists Advisories with structured filtering (including Pre-CVE HasCVE=false).
func (s *AdvisoryService) ListAdvisories(ctx context.Context, filter domain.AdvisoryFilter) ([]*domain.Advisory, domain.PageResult, error) {
	filter.Page = filter.Page.Normalize()
	items, total, err := s.advisories.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	for _, adv := range items {
		populatePendingCVEIDs(adv)
	}
	return items, domain.NewPageResult(filter.Page, total), nil
}

// GetAdvisory retrieves an Advisory with its linked CVE IDs, AffectedPackages, and References.
func (s *AdvisoryService) GetAdvisory(ctx context.Context, id uuid.UUID) (*domain.Advisory, error) {
	if id == uuid.Nil {
		return nil, fmt.Errorf("%w: advisory id is required", domain.ErrInvalidInput)
	}
	adv, err := s.advisories.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	populatePendingCVEIDs(adv)

	pkgs, err := s.advisories.ListAffectedPackagesByAdvisoryID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load affected packages: %w", err)
	}
	refs, err := s.advisories.ListReferencesByAdvisoryID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load references: %w", err)
	}
	adv.Affected = pkgs
	adv.References = refs
	return adv, nil
}

// SubmitAdvisory validates and ingests a User or Agent Advisory submission,
// routing it either directly to published (trusted) or into the Review Queue (pending_review).
func (s *AdvisoryService) SubmitAdvisory(ctx context.Context, actor Actor, req SubmitAdvisoryInput) (*domain.Advisory, error) {
	trustTier, reviewStatus, sourceSlug, submittedBy, err := ResolveSubmissionTrust(actor)
	if err != nil {
		return nil, err
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, fmt.Errorf("%w: title is required", domain.ErrInvalidInput)
	}
	if req.CVSSScore != nil && (*req.CVSSScore < 0 || *req.CVSSScore > 10) {
		return nil, fmt.Errorf("%w: cvss_score must be between 0.0 and 10.0", domain.ErrInvalidInput)
	}
	for _, rawCVE := range req.CVEIDs {
		if strings.TrimSpace(rawCVE) != "" && !ingest.IsValidCVEID(rawCVE) {
			return nil, fmt.Errorf("%w: invalid CVE ID %q", domain.ErrInvalidInput, rawCVE)
		}
	}

	externalID := strings.TrimSpace(req.ExternalID)
	if externalID == "" {
		externalID = fmt.Sprintf("%s-%s", sourceSlug, uuid.New().String())
	}

	pubAt := req.PublishedAt
	if pubAt == nil && reviewStatus == domain.ReviewStatusPublished {
		now := time.Now().UTC()
		pubAt = &now
	}

	var submittedByID *uuid.UUID
	if actor.UserID != uuid.Nil {
		uid := actor.UserID
		submittedByID = &uid
	}

	res, err := s.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:          sourceSlug,
		ExternalID:          externalID,
		Region:              req.Region,
		Title:               title,
		Summary:             req.Summary,
		ContentMarkdown:     req.ContentMarkdown,
		RawPayload:          req.RawPayload,
		SourceURL:           req.SourceURL,
		Severity:            req.Severity,
		CVSSScore:           req.CVSSScore,
		CVSSVector:          req.CVSSVector,
		Remediation:         req.Remediation,
		Tags:                req.Tags,
		CWEs:                req.CWEs,
		CVEIDs:              req.CVEIDs,
		ExtractCVEsFromText: false,
		AffectedPackages:    req.AffectedPackages,
		References:          req.References,
		TrustTier:           trustTier,
		ReviewStatus:        reviewStatus,
		SubmittedByType:     submittedBy,
		SubmittedByID:       submittedByID,
		PublishedAt:         pubAt,
	})
	if err != nil {
		return nil, err
	}

	s.recordAudit(ctx, actor, "advisory.submit", res.Advisory.ID.String(), map[string]any{
		"source_slug":   sourceSlug,
		"external_id":   res.Advisory.ExternalID,
		"trust_tier":    string(trustTier),
		"review_status": string(reviewStatus),
		"cve_ids":       res.Advisory.CVEIDs,
	})

	return res.Advisory, nil
}

// ReviewAdvisory approves or rejects a pending_review Advisory. Requires admin or analyst authority.
func (s *AdvisoryService) ReviewAdvisory(ctx context.Context, actor Actor, advisoryID uuid.UUID, approve bool, note string) (*domain.Advisory, error) {
	if !actor.IsAuthenticated() {
		return nil, domain.ErrUnauthorized
	}
	if !actor.CanReviewAdvisories() {
		return nil, fmt.Errorf("%w: admin or analyst role required to review advisories", domain.ErrForbidden)
	}
	if advisoryID == uuid.Nil {
		return nil, fmt.Errorf("%w: advisory id is required", domain.ErrInvalidInput)
	}

	var (
		adv *domain.Advisory
		err error
	)
	if approve {
		adv, err = s.pipeline.ApproveReviewedAdvisory(ctx, advisoryID, actor.UserID, note)
	} else {
		adv, err = s.pipeline.RejectReviewedAdvisory(ctx, advisoryID, actor.UserID, note)
	}
	if err != nil {
		return nil, err
	}

	action := "advisory.reject"
	if approve {
		action = "advisory.approve"
	}
	s.recordAudit(ctx, actor, action, adv.ID.String(), map[string]any{
		"approve":       approve,
		"review_status": string(adv.ReviewStatus),
		"reason":        strings.TrimSpace(note),
		"cve_ids":       adv.CVEIDs,
	})
	return adv, nil
}

// ListReviewQueue lists Advisories currently in pending_review status awaiting Analyst/Admin review.
func (s *AdvisoryService) ListReviewQueue(
	ctx context.Context,
	region string,
	severity domain.Severity,
	page domain.PageRequest,
) ([]*domain.Advisory, domain.PageResult, error) {
	return s.ListAdvisories(ctx, domain.AdvisoryFilter{
		Region:       strings.TrimSpace(region),
		Severity:     severity,
		ReviewStatus: domain.ReviewStatusPendingReview,
		Page:         page,
	})
}

func (s *AdvisoryService) recordAudit(ctx context.Context, actor Actor, action, resourceID string, metadata map[string]any) {
	if s.auditLogs == nil {
		return
	}
	actorType := actor.Type
	if !actorType.IsValid() {
		if actor.IsAgentOrToken() {
			actorType = domain.ActorTypeAgent
		} else {
			actorType = domain.ActorTypeUser
		}
	}
	var actorID *uuid.UUID
	if actor.UserID != uuid.Nil {
		id := actor.UserID
		actorID = &id
	}
	_ = s.auditLogs.Create(ctx, &domain.AuditLog{
		ActorType:    actorType,
		ActorID:      actorID,
		TokenID:      actor.TokenID,
		Action:       action,
		ResourceType: "advisory",
		ResourceID:   resourceID,
		Metadata:     metadata,
	})
}

func populatePendingCVEIDs(adv *domain.Advisory) {
	if adv == nil {
		return
	}
	if adv.ReviewStatus != domain.ReviewStatusPublished && len(adv.CVEIDs) == 0 {
		adv.CVEIDs = ingest.ExtractStoredCVEIDs(adv.RawPayload)
	}
}
