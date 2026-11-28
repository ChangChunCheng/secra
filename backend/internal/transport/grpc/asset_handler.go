package grpctransport

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/structpb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

// AssetHandler implements secrav2.AssetServiceServer backed by service.AssetService.
type AssetHandler struct {
	secrav2.UnimplementedAssetServiceServer
	assetSvc *service.AssetService
}

// NewAssetHandler constructs a gRPC AssetService handler.
func NewAssetHandler(assetSvc *service.AssetService) *AssetHandler {
	return &AssetHandler{assetSvc: assetSvc}
}

func (h *AssetHandler) CreateAsset(ctx context.Context, req *secrav2.CreateAssetRequest) (*secrav2.CreateAssetResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}

	var meta map[string]any
	if req.GetMetadata() != nil {
		meta = req.GetMetadata().AsMap()
	}

	asset, err := h.assetSvc.CreateAsset(ctx, service.CreateAssetInput{
		TeamID:      teamID,
		Name:        req.GetName(),
		AssetType:   req.GetAssetType(),
		VendorNorm:  req.GetVendorNorm(),
		ProductNorm: req.GetProductNorm(),
		Version:     req.GetVersion(),
		CPE:         req.GetCpe(),
		PURL:        req.GetPurl(),
		Keywords:    append([]string(nil), req.GetKeywords()...),
		Metadata:    meta,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateAssetResponse{
		Asset: AssetToProto(asset),
	}, nil
}

func (h *AssetHandler) GetAsset(ctx context.Context, req *secrav2.GetAssetRequest) (*secrav2.GetAssetResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	assetID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	asset, err := h.assetSvc.GetAsset(ctx, teamID, assetID)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.GetAssetResponse{
		Asset: AssetToProto(asset),
	}, nil
}

func (h *AssetHandler) ListAssets(ctx context.Context, req *secrav2.ListAssetsRequest) (*secrav2.ListAssetsResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}

	assets, page, err := h.assetSvc.ListAssets(ctx, domain.AssetFilter{
		TeamID:      teamID,
		Query:       req.GetQuery(),
		AssetType:   req.GetAssetType(),
		VendorNorm:  req.GetVendorNorm(),
		ProductNorm: req.GetProductNorm(),
		Page:        pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbAssets := make([]*secrav2.Asset, 0, len(assets))
	for _, a := range assets {
		pbAssets = append(pbAssets, AssetToProto(a))
	}
	return &secrav2.ListAssetsResponse{
		Assets: pbAssets,
		Page:   pageResponseToProto(page),
	}, nil
}

func (h *AssetHandler) UpdateAsset(ctx context.Context, req *secrav2.UpdateAssetRequest) (*secrav2.UpdateAssetResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	assetID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	var meta map[string]any
	if req.GetMetadata() != nil {
		meta = req.GetMetadata().AsMap()
	}

	asset, err := h.assetSvc.UpdateAsset(ctx, service.UpdateAssetInput{
		TeamID:          teamID,
		AssetID:         assetID,
		Name:            req.Name,
		AssetType:       req.AssetType,
		VendorNorm:      req.VendorNorm,
		ProductNorm:     req.ProductNorm,
		Version:         req.Version,
		CPE:             req.Cpe,
		PURL:            req.Purl,
		Keywords:        append([]string(nil), req.GetKeywords()...),
		ReplaceKeywords: req.GetReplaceKeywords(),
		Metadata:        meta,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateAssetResponse{
		Asset: AssetToProto(asset),
	}, nil
}

func (h *AssetHandler) DeleteAsset(ctx context.Context, req *secrav2.DeleteAssetRequest) (*secrav2.DeleteAssetResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	assetID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	if err := h.assetSvc.DeleteAsset(ctx, teamID, assetID); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteAssetResponse{Deleted: true}, nil
}

func (h *AssetHandler) ImportAssets(ctx context.Context, req *secrav2.ImportAssetsRequest) (*secrav2.ImportAssetsResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}

	payload := req.GetPayload()
	if len(payload) == 0 && req.GetPayloadText() != "" {
		payload = []byte(req.GetPayloadText())
	}

	res, err := h.assetSvc.ImportAssets(ctx, service.ImportAssetsInput{
		TeamID:          teamID,
		Format:          req.GetFormat(),
		Payload:         payload,
		ReplaceExisting: req.GetReplaceExisting(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbErrs := make([]*secrav2.AssetImportError, 0, len(res.Errors))
	for _, e := range res.Errors {
		pbErrs = append(pbErrs, &secrav2.AssetImportError{
			RowIndex:   int32(e.RowIndex),
			Identifier: e.Identifier,
			Message:    e.Message,
		})
	}

	return &secrav2.ImportAssetsResponse{
		ImportedCount:     int32(res.ImportedCount),
		UpdatedCount:      int32(res.UpdatedCount),
		SkippedCount:      int32(res.SkippedCount),
		Errors:            pbErrs,
		ExposuresDetected: int32(res.ExposuresDetected),
	}, nil
}

func (h *AssetHandler) ListExposures(ctx context.Context, req *secrav2.ListExposuresRequest) (*secrav2.ListExposuresResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.assetSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	assetID, err := parseOptionalUUID(req.GetAssetId(), "asset_id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	var isKEV *bool
	if req.IsKev != nil {
		v := req.GetIsKev()
		isKEV = &v
	}

	views, page, err := h.assetSvc.ListExposures(ctx, domain.ExposureFilter{
		TeamID:          teamID,
		AssetID:         assetID,
		MatchConfidence: matchConfidenceFromProto(req.GetMatchConfidence()),
		Severity:        severityFromProto(req.GetSeverity()),
		TriageStatus:    triageStatusFromProto(req.GetTriageStatus()),
		IsKEV:           isKEV,
		Page:            pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbViews := make([]*secrav2.Exposure, 0, len(views))
	for _, v := range views {
		pbViews = append(pbViews, assetExposureViewToProto(v))
	}
	return &secrav2.ListExposuresResponse{
		Exposures: pbViews,
		Page:      pageResponseToProto(page),
	}, nil
}

func (h *AssetHandler) CheckExposure(ctx context.Context, req *secrav2.CheckExposureRequest) (*secrav2.CheckExposureResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	var teamIDPtr *uuid.UUID
	if rawTeam := strings.TrimSpace(req.GetTeamId()); rawTeam != "" {
		tid, err := h.assetSvc.ResolveTeamID(ctx, rawTeam)
		if err != nil {
			return nil, MapDomainError(err)
		}
		teamIDPtr = &tid
	}

	res, err := h.assetSvc.CheckExposure(ctx, service.CheckExposureInput{
		TeamID:        teamIDPtr,
		Vendor:        req.GetVendor(),
		Product:       req.GetProduct(),
		Version:       req.GetVersion(),
		CPE:           req.GetCpe(),
		PURL:          req.GetPurl(),
		Keywords:      append([]string(nil), req.GetKeywords()...),
		MinSeverity:   severityFromProto(req.GetMinSeverity()),
		IncludePreCVE: req.GetIncludePreCve(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbViews := make([]*secrav2.Exposure, 0, len(res.Exposures))
	for _, v := range res.Exposures {
		pbViews = append(pbViews, assetExposureViewToProto(v))
	}
	return &secrav2.CheckExposureResponse{
		Exposures:      pbViews,
		ConfirmedCount: int32(res.ConfirmedCount),
		PotentialCount: int32(res.PotentialCount),
	}, nil
}

// AssetToProto converts a domain.Asset into its Protobuf representation.
func AssetToProto(a *domain.Asset) *secrav2.Asset {
	if a == nil {
		return nil
	}
	out := &secrav2.Asset{
		Id:           a.ID.String(),
		TeamId:       a.TeamID.String(),
		Name:         a.Name,
		AssetType:    a.AssetType,
		VendorNorm:   a.VendorNorm,
		ProductNorm:  a.ProductNorm,
		Version:      a.Version,
		Cpe:          a.CPE,
		Purl:         a.PURL,
		Keywords:     append([]string(nil), a.Keywords...),
		SourceFormat: a.SourceFormat,
		CreatedAt:    timestampToProto(a.CreatedAt),
		UpdatedAt:    timestampToProto(a.UpdatedAt),
	}
	if len(a.Metadata) > 0 {
		if st, err := structpb.NewStruct(normalizeStructMap(a.Metadata)); err == nil {
			out.Metadata = st
		}
	}
	return out
}

func matchConfidenceFromProto(c secrav2.MatchConfidence) domain.MatchConfidence {
	switch c {
	case secrav2.MatchConfidence_MATCH_CONFIDENCE_CONFIRMED_AFFECTED:
		return domain.MatchConfidenceConfirmedAffected
	case secrav2.MatchConfidence_MATCH_CONFIDENCE_POTENTIAL:
		return domain.MatchConfidencePotential
	default:
		return ""
	}
}

func assetExposureViewToProto(e *domain.ExposureView) *secrav2.Exposure {
	pb := exposureViewToProto(e)
	if pb == nil {
		return nil
	}
	if e.ID == uuid.Nil {
		pb.Id = ""
	}
	if e.TeamID == uuid.Nil {
		pb.TeamId = ""
	}
	if e.AssetID == uuid.Nil {
		pb.AssetId = ""
	}
	return pb
}
