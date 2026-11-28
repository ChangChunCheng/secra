package grpctransport

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

// SourceHandler implements secrav2.SourceServiceServer backed by service.SourceService.
type SourceHandler struct {
	secrav2.UnimplementedSourceServiceServer
	sourceSvc *service.SourceService
}

// NewSourceHandler creates a gRPC SourceService handler.
func NewSourceHandler(sourceSvc *service.SourceService) *SourceHandler {
	return &SourceHandler{sourceSvc: sourceSvc}
}

func (h *SourceHandler) ListSources(ctx context.Context, req *secrav2.ListSourcesRequest) (*secrav2.ListSourcesResponse, error) {
	sources, page, err := h.sourceSvc.ListSources(ctx, domain.SourceFilter{
		Region:   req.GetRegion(),
		Category: req.GetCategory(),
		Enabled:  req.Enabled,
		Page:     PageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbSources := make([]*secrav2.Source, 0, len(sources))
	for _, s := range sources {
		pbSources = append(pbSources, SourceToProto(s))
	}
	return &secrav2.ListSourcesResponse{
		Sources: pbSources,
		Page:    PageResponseToProto(page),
	}, nil
}

func (h *SourceHandler) GetSource(ctx context.Context, req *secrav2.GetSourceRequest) (*secrav2.GetSourceResponse, error) {
	src, err := h.sourceSvc.GetSource(ctx, req.GetId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.GetSourceResponse{
		Source: SourceToProto(src),
	}, nil
}

func (h *SourceHandler) CreateSource(ctx context.Context, req *secrav2.CreateSourceRequest) (*secrav2.CreateSourceResponse, error) {
	trustTier, err := trustTierFromProto(req.GetTrustTier())
	if err != nil {
		return nil, MapDomainError(err)
	}

	var cfg map[string]any
	if req.GetConfig() != nil {
		cfg = req.GetConfig().AsMap()
	}

	src, err := h.sourceSvc.CreateSource(ctx, service.CreateSourceInput{
		Slug:         req.GetSlug(),
		Name:         req.GetName(),
		Category:     req.GetCategory(),
		Region:       req.GetRegion(),
		Protocol:     req.GetProtocol(),
		TrustTier:    trustTier,
		PriorityRank: int(req.GetPriorityRank()),
		Config:       cfg,
		Enabled:      req.GetEnabled(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateSourceResponse{
		Source: SourceToProto(src),
	}, nil
}

func (h *SourceHandler) UpdateSource(ctx context.Context, req *secrav2.UpdateSourceRequest) (*secrav2.UpdateSourceResponse, error) {
	input := service.UpdateSourceInput{
		IDOrSlug: req.GetId(),
		Name:     req.Name,
		Region:   req.Region,
		Enabled:  req.Enabled,
	}

	if req.TrustTier != nil {
		tier, err := trustTierFromProto(*req.TrustTier)
		if err != nil {
			return nil, MapDomainError(err)
		}
		input.TrustTier = &tier
	}
	if req.PriorityRank != nil {
		pr := int(*req.PriorityRank)
		input.PriorityRank = &pr
	}
	if req.Config != nil {
		input.Config = req.Config.AsMap()
		input.HasConfig = true
	}

	src, err := h.sourceSvc.UpdateSource(ctx, input)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateSourceResponse{
		Source: SourceToProto(src),
	}, nil
}

func (h *SourceHandler) DeleteSource(ctx context.Context, req *secrav2.DeleteSourceRequest) (*secrav2.DeleteSourceResponse, error) {
	if err := h.sourceSvc.DeleteSource(ctx, req.GetId()); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteSourceResponse{Deleted: true}, nil
}

func (h *SourceHandler) TriggerCollector(ctx context.Context, req *secrav2.TriggerCollectorRequest) (*secrav2.TriggerCollectorResponse, error) {
	run, err := h.sourceSvc.TriggerCollector(ctx, service.TriggerCollectorInput{
		IDOrSlug:   req.GetId(),
		IsBackfill: req.GetIsBackfill(),
		Since:      timestampFromProto(req.GetSince()),
		Until:      timestampFromProto(req.GetUntil()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.TriggerCollectorResponse{
		Run: CollectorRunToProto(run),
	}, nil
}

func (h *SourceHandler) ListCollectorRuns(ctx context.Context, req *secrav2.ListCollectorRunsRequest) (*secrav2.ListCollectorRunsResponse, error) {
	statusFilter, err := collectorRunStatusFromProto(req.GetStatus())
	if err != nil {
		return nil, MapDomainError(err)
	}

	runs, page, err := h.sourceSvc.ListCollectorRuns(ctx, service.ListCollectorRunsInput{
		SourceIDOrSlug: req.GetSourceId(),
		Status:         statusFilter,
		Page:           PageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbRuns := make([]*secrav2.CollectorRun, 0, len(runs))
	for _, r := range runs {
		pbRuns = append(pbRuns, CollectorRunToProto(r))
	}
	return &secrav2.ListCollectorRunsResponse{
		Runs: pbRuns,
		Page: PageResponseToProto(page),
	}, nil
}

// SourceToProto converts a domain.Source into its Protobuf representation.
func SourceToProto(s *domain.Source) *secrav2.Source {
	if s == nil {
		return nil
	}
	out := &secrav2.Source{
		Id:            s.ID.String(),
		Slug:          s.Slug,
		Name:          s.Name,
		Category:      s.Category,
		Region:        s.Region,
		Protocol:      s.Protocol,
		TrustTier:     trustTierToProto(s.TrustTier),
		PriorityRank:  int32(s.PriorityRank),
		Enabled:       s.Enabled,
		BuiltIn:       s.BuiltIn,
		LastSuccessAt: optionalTimestamp(s.LastSuccessAt),
		LastError:     s.LastError,
		LastRunStatus: collectorRunStatusToProto(s.LastRunStatus),
		CreatedAt:     timestamppb.New(s.CreatedAt),
		UpdatedAt:     timestamppb.New(s.UpdatedAt),
	}
	if len(s.Config) > 0 {
		if st, err := structpb.NewStruct(normalizeStructMap(s.Config)); err == nil {
			out.Config = st
		}
	}
	if len(s.CursorState) > 0 {
		if st, err := structpb.NewStruct(normalizeStructMap(s.CursorState)); err == nil {
			out.CursorState = st
		}
	}
	return out
}

// CollectorRunToProto converts a domain.CollectorRun into its Protobuf representation.
func CollectorRunToProto(r *domain.CollectorRun) *secrav2.CollectorRun {
	if r == nil {
		return nil
	}
	return &secrav2.CollectorRun{
		Id:            r.ID.String(),
		SourceId:      r.SourceID.String(),
		SourceSlug:    r.SourceSlug,
		Status:        collectorRunStatusToProto(r.Status),
		StartedAt:     timestamppb.New(r.StartedAt),
		FinishedAt:    optionalTimestamp(r.FinishedAt),
		ItemsFetched:  int32(r.ItemsFetched),
		ItemsUpserted: int32(r.ItemsUpserted),
		ErrorMessage:  r.ErrorMessage,
		IsBackfill:    r.IsBackfill,
	}
}

func trustTierFromProto(tier secrav2.TrustTier) (domain.TrustTier, error) {
	switch tier {
	case secrav2.TrustTier_TRUST_TIER_UNSPECIFIED:
		return "", nil
	case secrav2.TrustTier_TRUST_TIER_OFFICIAL:
		return domain.TrustTierOfficial, nil
	case secrav2.TrustTier_TRUST_TIER_TRUSTED:
		return domain.TrustTierTrusted, nil
	case secrav2.TrustTier_TRUST_TIER_REVIEW_REQUIRED:
		return domain.TrustTierReviewRequired, nil
	default:
		return "", fmt.Errorf("%w: unsupported trust_tier %v", domain.ErrInvalidInput, tier)
	}
}

func collectorRunStatusFromProto(st secrav2.CollectorRunStatus) (domain.CollectorRunStatus, error) {
	switch st {
	case secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_UNSPECIFIED:
		return "", nil
	case secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_RUNNING:
		return domain.CollectorRunRunning, nil
	case secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_SUCCEEDED:
		return domain.CollectorRunSucceeded, nil
	case secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_FAILED:
		return domain.CollectorRunFailed, nil
	case secrav2.CollectorRunStatus_COLLECTOR_RUN_STATUS_PARTIAL:
		return domain.CollectorRunPartial, nil
	default:
		return "", fmt.Errorf("%w: unsupported collector_run_status %v", domain.ErrInvalidInput, st)
	}
}
