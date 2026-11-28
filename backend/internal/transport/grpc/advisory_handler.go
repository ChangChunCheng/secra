package grpctransport

import (
	"context"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

// AdvisoryHandler implements secrav2.AdvisoryServiceServer.
type AdvisoryHandler struct {
	secrav2.UnimplementedAdvisoryServiceServer

	service *service.AdvisoryService
	// ActorFromContext extracts the authenticated caller Actor from request context.
	// cmd/server injects an adapter over auth.PrincipalFromContext.
	ActorFromContext func(context.Context) service.Actor
}

// NewAdvisoryHandler constructs an AdvisoryHandler.
func NewAdvisoryHandler(svc *service.AdvisoryService, actorFn func(context.Context) service.Actor) *AdvisoryHandler {
	return &AdvisoryHandler{
		service:          svc,
		ActorFromContext: actorFn,
	}
}

func (h *AdvisoryHandler) actorFromContext(ctx context.Context) service.Actor {
	if h.ActorFromContext == nil {
		return service.Actor{}
	}
	return h.ActorFromContext(ctx)
}

func (h *AdvisoryHandler) ListAdvisories(ctx context.Context, req *secrav2.ListAdvisoriesRequest) (*secrav2.ListAdvisoriesResponse, error) {
	if req == nil {
		req = &secrav2.ListAdvisoriesRequest{}
	}
	var hasCVE *bool
	if req.HasCve != nil {
		v := req.GetHasCve()
		hasCVE = &v
	}

	items, page, err := h.service.ListAdvisories(ctx, domain.AdvisoryFilter{
		Query:           req.GetQuery(),
		Region:          req.GetRegion(),
		SourceSlug:      req.GetSourceSlug(),
		Severity:        severityFromProto(req.GetSeverity()),
		ReviewStatus:    reviewStatusFromProto(req.GetReviewStatus()),
		HasCVE:          hasCVE,
		PublishedAfter:  timestampFromProto(req.GetPublishedAfter()),
		PublishedBefore: timestampFromProto(req.GetPublishedBefore()),
		Page:            pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, mapIntelError(err)
	}

	out := make([]*secrav2.Advisory, 0, len(items))
	for _, adv := range items {
		out = append(out, advisoryToProto(adv))
	}
	return &secrav2.ListAdvisoriesResponse{
		Advisories: out,
		Page:       pageResponseToProto(page),
	}, nil
}

func (h *AdvisoryHandler) GetAdvisory(ctx context.Context, req *secrav2.GetAdvisoryRequest) (*secrav2.GetAdvisoryResponse, error) {
	id, err := uuid.Parse(req.GetId())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid advisory id: %v", err)
	}
	adv, err := h.service.GetAdvisory(ctx, id)
	if err != nil {
		return nil, mapIntelError(err)
	}
	return &secrav2.GetAdvisoryResponse{
		Advisory: advisoryToProto(adv),
	}, nil
}

func (h *AdvisoryHandler) SubmitAdvisory(ctx context.Context, req *secrav2.SubmitAdvisoryRequest) (*secrav2.SubmitAdvisoryResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	actor := h.actorFromContext(ctx)

	adv, err := h.service.SubmitAdvisory(ctx, actor, service.SubmitAdvisoryInput{
		ExternalID:       req.GetExternalId(),
		Title:            req.GetTitle(),
		Summary:          req.GetSummary(),
		ContentMarkdown:  req.GetContentMarkdown(),
		SourceURL:        req.GetSourceUrl(),
		Region:           req.GetRegion(),
		CVEIDs:           append([]string(nil), req.GetCveIds()...),
		AffectedPackages: affectedPackagesFromProto(req.GetAffectedPackages()),
		References:       advisoryReferencesFromProto(req.GetReferences()),
		Severity:         severityFromProto(req.GetSeverity()),
		CVSSScore:        copyFloat64Ptr(req.CvssScore),
		CVSSVector:       req.GetCvssVector(),
		Remediation:      req.GetRemediation(),
		Tags:             append([]string(nil), req.GetTags()...),
		PublishedAt:      timestampFromProto(req.GetPublishedAt()),
	})
	if err != nil {
		return nil, mapIntelError(err)
	}
	return &secrav2.SubmitAdvisoryResponse{
		Advisory: advisoryToProto(adv),
	}, nil
}

func (h *AdvisoryHandler) ReviewAdvisory(ctx context.Context, req *secrav2.ReviewAdvisoryRequest) (*secrav2.ReviewAdvisoryResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	id, err := uuid.Parse(req.GetId())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid advisory id: %v", err)
	}
	actor := h.actorFromContext(ctx)

	adv, err := h.service.ReviewAdvisory(ctx, actor, id, req.GetApprove(), req.GetReason())
	if err != nil {
		return nil, mapIntelError(err)
	}
	return &secrav2.ReviewAdvisoryResponse{
		Advisory: advisoryToProto(adv),
	}, nil
}

func (h *AdvisoryHandler) ListReviewQueue(ctx context.Context, req *secrav2.ListReviewQueueRequest) (*secrav2.ListReviewQueueResponse, error) {
	if req == nil {
		req = &secrav2.ListReviewQueueRequest{}
	}
	items, page, err := h.service.ListReviewQueue(
		ctx,
		req.GetRegion(),
		severityFromProto(req.GetSeverity()),
		pageRequestFromProto(req.GetPage()),
	)
	if err != nil {
		return nil, mapIntelError(err)
	}

	out := make([]*secrav2.Advisory, 0, len(items))
	for _, adv := range items {
		out = append(out, advisoryToProto(adv))
	}
	return &secrav2.ListReviewQueueResponse{
		Advisories: out,
		Page:       pageResponseToProto(page),
	}, nil
}
