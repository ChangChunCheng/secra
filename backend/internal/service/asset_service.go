package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/matching"
)

// AssetServiceDeps wires repositories, audit logging, and the matching Engine for AssetService.
type AssetServiceDeps struct {
	Assets    domain.AssetRepository
	Exposures domain.ExposureRepository
	Teams     domain.TeamRepository
	Triage    domain.TriageRepository
	AuditLogs domain.AuditLogRepository
	Matcher   *matching.Engine
	EventBus  domain.EventBus // optional
}

// CreateAssetInput captures fields to register a new Team Asset.
type CreateAssetInput struct {
	TeamID       uuid.UUID
	Name         string
	AssetType    string
	VendorNorm   string
	ProductNorm  string
	Version      string
	CPE          string
	PURL         string
	Keywords     []string
	SourceFormat string
	Metadata     map[string]any
}

// UpdateAssetInput captures partial mutations on an existing Team Asset.
type UpdateAssetInput struct {
	TeamID          uuid.UUID
	AssetID         uuid.UUID
	Name            *string
	AssetType       *string
	VendorNorm      *string
	ProductNorm     *string
	Version         *string
	CPE             *string
	PURL            *string
	Keywords        []string
	ReplaceKeywords bool
	Metadata        map[string]any
}

// ImportAssetsInput captures a batch CycloneDX SBOM, CSV, or JSON import into a Team's inventory.
type ImportAssetsInput struct {
	TeamID          uuid.UUID
	Format          string
	Payload         []byte
	ReplaceExisting bool
}

// ImportAssetsResult reports counts, per-row warnings/errors, and newly detected exposures.
type ImportAssetsResult struct {
	ImportedCount     int
	UpdatedCount      int
	SkippedCount      int
	Warnings          []string
	Errors            []matching.ImportRowError
	ExposuresDetected int
}

// CheckExposureInput evaluates exposure either for an entire Team inventory (when TeamID is set)
// or for ad-hoc product/CPE/PURL/keyword identifiers.
type CheckExposureInput struct {
	TeamID        *uuid.UUID
	Vendor        string
	Product       string
	Version       string
	CPE           string
	PURL          string
	Keywords      []string
	MinSeverity   domain.Severity
	IncludePreCVE bool
}

// CheckExposureResult holds evaluated Exposure views along with confirmed/potential counts.
type CheckExposureResult struct {
	Exposures      []*domain.ExposureView
	ConfirmedCount int
	PotentialCount int
}

// AssetService manages Team Asset inventories, batch SBOM/CSV/JSON imports,
// Team Exposure queries, and ad-hoc or Team-scoped exposure checks.
type AssetService struct {
	assets    domain.AssetRepository
	exposures domain.ExposureRepository
	teams     domain.TeamRepository
	triage    domain.TriageRepository
	audit     *auth.AuditLogger
	matcher   *matching.Engine
	eventBus  domain.EventBus
}

// NewAssetService constructs an AssetService.
func NewAssetService(deps AssetServiceDeps) *AssetService {
	return &AssetService{
		assets:    deps.Assets,
		exposures: deps.Exposures,
		teams:     deps.Teams,
		triage:    deps.Triage,
		audit:     auth.NewAuditLogger(deps.AuditLogs),
		matcher:   deps.Matcher,
		eventBus:  deps.EventBus,
	}
}

// ResolveTeamID resolves a Team UUID or slug into a canonical Team UUID.
func (s *AssetService) ResolveTeamID(ctx context.Context, idOrSlug string) (uuid.UUID, error) {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return uuid.Nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if id, err := uuid.Parse(trimmed); err == nil {
		if s.teams != nil {
			team, err := s.teams.GetByID(ctx, id)
			if err != nil {
				return uuid.Nil, err
			}
			return team.ID, nil
		}
		return id, nil
	}
	if s.teams == nil {
		return uuid.Nil, fmt.Errorf("%w: invalid team_id UUID", domain.ErrInvalidInput)
	}
	team, err := s.teams.GetByIDOrSlug(ctx, trimmed)
	if err != nil {
		return uuid.Nil, err
	}
	return team.ID, nil
}

// CreateAsset registers a new Asset in a Team's inventory, evaluates its Exposures,
// and writes an attributed AuditLog record.
func (s *AssetService) CreateAsset(ctx context.Context, input CreateAssetInput) (*domain.Asset, error) {
	if input.TeamID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}
	if err := s.ensureTeamExists(ctx, input.TeamID); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: asset name is required", domain.ErrInvalidInput)
	}

	cpeStr := strings.TrimSpace(input.CPE)
	if cpeStr != "" {
		if _, err := matching.ParseCPE(cpeStr); err != nil {
			return nil, err
		}
	}
	purlStr := strings.TrimSpace(input.PURL)
	if purlStr != "" {
		if _, err := matching.ParsePURL(purlStr); err != nil {
			return nil, err
		}
	}

	vendorNorm, productNorm, version := matching.DeriveIdentifiers(
		input.VendorNorm,
		input.ProductNorm,
		input.Version,
		cpeStr,
		purlStr,
	)

	assetType := strings.ToLower(strings.TrimSpace(input.AssetType))
	if assetType == "" {
		assetType = "software"
	}
	sourceFormat := strings.ToLower(strings.TrimSpace(input.SourceFormat))
	if sourceFormat == "" {
		sourceFormat = "manual"
	}

	asset := &domain.Asset{
		TeamID:       input.TeamID,
		Name:         name,
		AssetType:    assetType,
		VendorNorm:   vendorNorm,
		ProductNorm:  productNorm,
		Version:      version,
		CPE:          cpeStr,
		PURL:         purlStr,
		Keywords:     cleanAssetKeywords(input.Keywords),
		SourceFormat: sourceFormat,
		Metadata:     cloneAssetMeta(input.Metadata),
	}

	if err := s.assets.Create(ctx, asset); err != nil {
		return nil, err
	}

	if s.matcher != nil {
		if _, err := s.matcher.EvaluateAsset(ctx, asset); err != nil {
			return nil, fmt.Errorf("evaluate exposures for created asset %s: %w", asset.ID, err)
		}
	}

	if err := s.audit.Record(ctx, "asset.create", "asset", asset.ID.String(), map[string]any{
		"team_id":      asset.TeamID.String(),
		"name":         asset.Name,
		"asset_type":   asset.AssetType,
		"vendor_norm":  asset.VendorNorm,
		"product_norm": asset.ProductNorm,
		"version":      asset.Version,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return asset, nil
}

// GetAsset retrieves a single Team Asset by ID.
func (s *AssetService) GetAsset(ctx context.Context, teamID, assetID uuid.UUID) (*domain.Asset, error) {
	if teamID == uuid.Nil || assetID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and asset id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamRead(ctx, teamID, false); err != nil {
		return nil, err
	}
	return s.assets.GetByID(ctx, teamID, assetID)
}

// ListAssets lists Assets registered in a Team's inventory with optional filtering and pagination.
func (s *AssetService) ListAssets(ctx context.Context, filter domain.AssetFilter) ([]*domain.Asset, domain.PageResult, error) {
	if filter.TeamID == uuid.Nil {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamRead(ctx, filter.TeamID, false); err != nil {
		return nil, domain.PageResult{}, err
	}

	filter.Page = filter.Page.Normalize()
	filter.Query = strings.TrimSpace(filter.Query)
	filter.AssetType = strings.ToLower(strings.TrimSpace(filter.AssetType))
	if filter.VendorNorm != "" {
		filter.VendorNorm = matching.NormalizeIdentifier(filter.VendorNorm)
	}
	if filter.ProductNorm != "" {
		filter.ProductNorm = matching.NormalizeIdentifier(filter.ProductNorm)
	}

	items, total, err := s.assets.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return items, domain.NewPageResult(filter.Page, total), nil
}

// UpdateAsset applies partial updates to a Team Asset, automatically re-evaluates Exposures
// (clearing stale exposures when patched to a safe version), and records an AuditLog entry.
func (s *AssetService) UpdateAsset(ctx context.Context, input UpdateAssetInput) (*domain.Asset, error) {
	if input.TeamID == uuid.Nil || input.AssetID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and asset id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}

	asset, err := s.assets.GetByID(ctx, input.TeamID, input.AssetID)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, 8)
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: asset name must not be empty", domain.ErrInvalidInput)
		}
		asset.Name = name
		changed = append(changed, "name")
	}
	if input.AssetType != nil {
		assetType := strings.ToLower(strings.TrimSpace(*input.AssetType))
		if assetType == "" {
			assetType = "software"
		}
		asset.AssetType = assetType
		changed = append(changed, "asset_type")
	}
	if input.VendorNorm != nil {
		asset.VendorNorm = matching.NormalizeIdentifier(*input.VendorNorm)
		changed = append(changed, "vendor_norm")
	}
	if input.ProductNorm != nil {
		asset.ProductNorm = matching.NormalizeIdentifier(*input.ProductNorm)
		changed = append(changed, "product_norm")
	}
	if input.Version != nil {
		asset.Version = strings.TrimSpace(*input.Version)
		changed = append(changed, "version")
	}
	if input.CPE != nil {
		cpeStr := strings.TrimSpace(*input.CPE)
		if cpeStr != "" {
			if _, err := matching.ParseCPE(cpeStr); err != nil {
				return nil, err
			}
		}
		asset.CPE = cpeStr
		changed = append(changed, "cpe")
	}
	if input.PURL != nil {
		purlStr := strings.TrimSpace(*input.PURL)
		if purlStr != "" {
			if _, err := matching.ParsePURL(purlStr); err != nil {
				return nil, err
			}
		}
		asset.PURL = purlStr
		changed = append(changed, "purl")
	}
	if input.ReplaceKeywords {
		asset.Keywords = cleanAssetKeywords(input.Keywords)
		changed = append(changed, "keywords")
	} else if len(input.Keywords) > 0 {
		merged := append(append([]string(nil), asset.Keywords...), input.Keywords...)
		asset.Keywords = cleanAssetKeywords(merged)
		changed = append(changed, "keywords")
	}
	if input.Metadata != nil {
		asset.Metadata = cloneAssetMeta(input.Metadata)
		changed = append(changed, "metadata")
	}

	// Re-derive missing vendor/product from updated CPE/PURL without overwriting explicit version.
	if asset.VendorNorm == "" || asset.ProductNorm == "" {
		vNorm, pNorm, _ := matching.DeriveIdentifiers(asset.VendorNorm, asset.ProductNorm, asset.Version, asset.CPE, asset.PURL)
		if asset.VendorNorm == "" {
			asset.VendorNorm = vNorm
		}
		if asset.ProductNorm == "" {
			asset.ProductNorm = pNorm
		}
	}

	if err := s.assets.Update(ctx, asset); err != nil {
		return nil, err
	}

	if s.matcher != nil {
		if _, err := s.matcher.EvaluateAsset(ctx, asset); err != nil {
			return nil, fmt.Errorf("re-evaluate exposures for updated asset %s: %w", asset.ID, err)
		}
	}

	if err := s.audit.Record(ctx, "asset.update", "asset", asset.ID.String(), map[string]any{
		"team_id":        asset.TeamID.String(),
		"changed_fields": changed,
		"version":        asset.Version,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return asset, nil
}

// DeleteAsset removes a Team Asset (and its cascaded Exposures) and records an AuditLog entry.
func (s *AssetService) DeleteAsset(ctx context.Context, teamID, assetID uuid.UUID) error {
	if teamID == uuid.Nil || assetID == uuid.Nil {
		return fmt.Errorf("%w: team_id and asset id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamWrite(ctx, teamID); err != nil {
		return err
	}

	if err := s.assets.Delete(ctx, teamID, assetID); err != nil {
		return err
	}

	if err := s.audit.Record(ctx, "asset.delete", "asset", assetID.String(), map[string]any{
		"team_id": teamID.String(),
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

// ImportAssets parses a CycloneDX JSON SBOM, CSV, or JSON batch payload, upserts Team Assets,
// evaluates Exposures across imported assets, and returns structured counts and warnings.
func (s *AssetService) ImportAssets(ctx context.Context, input ImportAssetsInput) (*ImportAssetsResult, error) {
	if input.TeamID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}
	if err := s.ensureTeamExists(ctx, input.TeamID); err != nil {
		return nil, err
	}

	parsed, rowErrs, err := matching.ParseAssetsDetailed(input.Format, input.Payload)
	if err != nil {
		return nil, err
	}

	warnings := make([]string, 0, len(rowErrs))
	skipped := 0
	for _, re := range rowErrs {
		warnings = append(warnings, re.String())
		if re.Skipped {
			skipped++
		}
	}

	if input.ReplaceExisting {
		if err := s.assets.DeleteAllByTeam(ctx, input.TeamID); err != nil {
			return nil, fmt.Errorf("clear existing team assets: %w", err)
		}
	}

	domainAssets := make([]*domain.Asset, 0, len(parsed))
	for _, item := range parsed {
		domainAssets = append(domainAssets, &domain.Asset{
			TeamID:       input.TeamID,
			Name:         item.Name,
			AssetType:    item.AssetType,
			VendorNorm:   item.VendorNorm,
			ProductNorm:  item.ProductNorm,
			Version:      item.Version,
			CPE:          item.CPE,
			PURL:         item.PURL,
			Keywords:     cleanAssetKeywords(item.Keywords),
			SourceFormat: item.SourceFormat,
			Metadata:     cloneAssetMeta(item.Metadata),
		})
	}

	created, updated, err := s.assets.UpsertBatch(ctx, input.TeamID, domainAssets)
	if err != nil {
		return nil, fmt.Errorf("upsert imported assets: %w", err)
	}

	exposuresDetected := 0
	if s.matcher != nil && len(domainAssets) > 0 {
		detected, err := s.matcher.EvaluateAssets(ctx, domainAssets)
		if err != nil {
			return nil, fmt.Errorf("evaluate exposures after import: %w", err)
		}
		exposuresDetected = len(detected)
	}

	if err := s.audit.Record(ctx, "asset.import", "team", input.TeamID.String(), map[string]any{
		"format":             strings.ToLower(strings.TrimSpace(input.Format)),
		"replace_existing":   input.ReplaceExisting,
		"imported_count":     created,
		"updated_count":      updated,
		"skipped_count":      skipped,
		"exposures_detected": exposuresDetected,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return &ImportAssetsResult{
		ImportedCount:     created,
		UpdatedCount:      updated,
		SkippedCount:      skipped,
		Warnings:          warnings,
		Errors:            rowErrs,
		ExposuresDetected: exposuresDetected,
	}, nil
}

// ListExposures returns paginated Exposure views for a Team, enriched with Asset,
// Vulnerability/Advisory, and current Team TriageStatus information.
func (s *AssetService) ListExposures(ctx context.Context, filter domain.ExposureFilter) ([]*domain.ExposureView, domain.PageResult, error) {
	if filter.TeamID == uuid.Nil {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeTeamRead(ctx, filter.TeamID, false); err != nil {
		return nil, domain.PageResult{}, err
	}
	if filter.MatchConfidence != "" && !filter.MatchConfidence.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid match_confidence %q", domain.ErrInvalidInput, filter.MatchConfidence)
	}
	if filter.Severity != "" && !filter.Severity.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid severity %q", domain.ErrInvalidInput, filter.Severity)
	}
	if filter.TriageStatus != "" && !filter.TriageStatus.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid triage_status %q", domain.ErrInvalidInput, filter.TriageStatus)
	}

	filter.Page = filter.Page.Normalize()
	views, total, err := s.exposures.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	s.ensureTriageStatus(ctx, filter.TeamID, views)

	return views, domain.NewPageResult(filter.Page, total), nil
}

// CheckExposure evaluates exposure either for an entire Team's Asset inventory (when input.TeamID is set)
// or for ad-hoc (vendor, product, version, cpe, purl, keywords) identifiers.
func (s *AssetService) CheckExposure(ctx context.Context, input CheckExposureInput) (*CheckExposureResult, error) {
	if input.MinSeverity != "" && !input.MinSeverity.IsValid() {
		return nil, fmt.Errorf("%w: invalid min_severity %q", domain.ErrInvalidInput, input.MinSeverity)
	}

	// Team-scoped inventory evaluation.
	if input.TeamID != nil && *input.TeamID != uuid.Nil {
		teamID := *input.TeamID
		if err := s.authorizeTeamRead(ctx, teamID, true); err != nil {
			return nil, err
		}
		if err := s.ensureTeamExists(ctx, teamID); err != nil {
			return nil, err
		}

		if s.matcher != nil {
			if _, err := s.matcher.EvaluateTeam(ctx, teamID); err != nil {
				return nil, fmt.Errorf("evaluate team %s exposures: %w", teamID, err)
			}
		}

		allViews, err := s.listAllTeamExposureViews(ctx, teamID)
		if err != nil {
			return nil, err
		}
		s.ensureTriageStatus(ctx, teamID, allViews)

		filtered := make([]*domain.ExposureView, 0, len(allViews))
		var confirmed, potential int
		for _, v := range allViews {
			if !input.IncludePreCVE && v.VulnerabilityID == nil {
				continue
			}
			if input.MinSeverity.IsValid() && v.Severity.Rank() < input.MinSeverity.Rank() {
				continue
			}
			filtered = append(filtered, v)
			if v.MatchConfidence == domain.MatchConfidenceConfirmedAffected {
				confirmed++
			} else {
				potential++
			}
		}

		return &CheckExposureResult{
			Exposures:      filtered,
			ConfirmedCount: confirmed,
			PotentialCount: potential,
		}, nil
	}

	// Ad-hoc identifier evaluation.
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.CanReadIntel() && !p.CanReadAssets() {
		return nil, fmt.Errorf("%w: intel:read or assets:read scope required", domain.ErrForbidden)
	}
	if s.matcher == nil {
		return nil, fmt.Errorf("%w: matching engine not configured", domain.ErrInvalidInput)
	}

	cands, err := s.matcher.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		Vendor:        input.Vendor,
		Product:       input.Product,
		Version:       input.Version,
		CPE:           input.CPE,
		PURL:          input.PURL,
		Keywords:      input.Keywords,
		MinSeverity:   input.MinSeverity,
		IncludePreCVE: input.IncludePreCVE,
	})
	if err != nil {
		return nil, err
	}

	vNorm, pNorm, effVer := matching.DeriveIdentifiers(input.Vendor, input.Product, input.Version, input.CPE, input.PURL)
	assetName := strings.TrimSpace(pNorm)
	if vNorm != "" && pNorm != "" {
		assetName = vNorm + "/" + pNorm
	} else if assetName == "" {
		if strings.TrimSpace(input.PURL) != "" {
			assetName = strings.TrimSpace(input.PURL)
		} else if strings.TrimSpace(input.CPE) != "" {
			assetName = strings.TrimSpace(input.CPE)
		} else if len(input.Keywords) > 0 {
			assetName = strings.TrimSpace(input.Keywords[0])
		}
	}

	views := make([]*domain.ExposureView, 0, len(cands))
	var confirmed, potential int
	for _, cand := range cands {
		views = append(views, &domain.ExposureView{
			AssetName:       assetName,
			AssetVersion:    effVer,
			VulnerabilityID: cand.VulnerabilityID,
			CVEID:           cand.CVEID,
			AdvisoryID:      cand.AdvisoryID,
			AdvisoryTitle:   cand.AdvisoryTitle,
			Severity:        cand.Severity,
			CVSSScore:       cand.CVSSScore,
			IsKEV:           cand.IsKEV,
			MatchConfidence: cand.MatchConfidence,
			MatchedReason:   cand.MatchedReason,
			TriageStatus:    domain.TriageStatusNew,
			FirstDetectedAt: cand.EvaluatedAt,
			LastEvaluatedAt: cand.EvaluatedAt,
		})
		if cand.MatchConfidence == domain.MatchConfidenceConfirmedAffected {
			confirmed++
		} else {
			potential++
		}
	}

	return &CheckExposureResult{
		Exposures:      views,
		ConfirmedCount: confirmed,
		PotentialCount: potential,
	}, nil
}

// --- RBAC, Team membership & helper methods ---

func (s *AssetService) authorizeTeamRead(ctx context.Context, teamID uuid.UUID, allowIntelRead bool) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}

	allowedScope := p.CanReadAssets() || (allowIntelRead && p.CanReadIntel())
	if !allowedScope {
		return fmt.Errorf("%w: assets:read scope required", domain.ErrForbidden)
	}
	return s.checkTeamAccess(ctx, p, teamID)
}

func (s *AssetService) authorizeTeamWrite(ctx context.Context, teamID uuid.UUID) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if !p.CanWriteAssets() {
		return fmt.Errorf("%w: assets:write scope required", domain.ErrForbidden)
	}
	return s.checkTeamAccess(ctx, p, teamID)
}

func (s *AssetService) checkTeamAccess(ctx context.Context, p *auth.Principal, teamID uuid.UUID) error {
	if p.IsAnalystOrAdmin() {
		return nil
	}
	if p.IsAgent() {
		if p.TeamID != nil && *p.TeamID != uuid.Nil && *p.TeamID != teamID {
			return fmt.Errorf("%w: api token is scoped to a different team", domain.ErrForbidden)
		}
		return nil
	}
	if s.teams == nil {
		return nil
	}
	if _, err := s.teams.GetMembership(ctx, teamID, p.UserID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: must be a member of team to access its assets", domain.ErrForbidden)
		}
		return err
	}
	return nil
}

func (s *AssetService) ensureTeamExists(ctx context.Context, teamID uuid.UUID) error {
	if s.teams == nil {
		return nil
	}
	_, err := s.teams.GetByID(ctx, teamID)
	return err
}

func (s *AssetService) listAllTeamExposureViews(ctx context.Context, teamID uuid.UUID) ([]*domain.ExposureView, error) {
	if s.exposures == nil {
		return []*domain.ExposureView{}, nil
	}
	var all []*domain.ExposureView
	page := 1
	for {
		batch, total, err := s.exposures.List(ctx, domain.ExposureFilter{
			TeamID: teamID,
			Page: domain.PageRequest{
				Page:     page,
				PageSize: domain.MaxPageSize,
			},
		})
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) == 0 || int64(page*domain.MaxPageSize) >= total {
			break
		}
		page++
	}
	return all, nil
}

func (s *AssetService) ensureTriageStatus(ctx context.Context, teamID uuid.UUID, views []*domain.ExposureView) {
	for _, v := range views {
		if v == nil || v.TriageStatus.IsValid() {
			continue
		}
		if s.triage != nil {
			if v.VulnerabilityID != nil && *v.VulnerabilityID != uuid.Nil {
				if rec, err := s.triage.GetByVulnerability(ctx, teamID, *v.VulnerabilityID); err == nil && rec != nil && rec.Status.IsValid() {
					v.TriageStatus = rec.Status
					continue
				}
			} else if v.AdvisoryID != nil && *v.AdvisoryID != uuid.Nil {
				if rec, err := s.triage.GetByAdvisory(ctx, teamID, *v.AdvisoryID); err == nil && rec != nil && rec.Status.IsValid() {
					v.TriageStatus = rec.Status
					continue
				}
			}
		}
		v.TriageStatus = domain.TriageStatusNew
	}
}

func cleanAssetKeywords(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		kw := strings.TrimSpace(raw)
		if kw == "" {
			continue
		}
		low := strings.ToLower(kw)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, kw)
	}
	return out
}

func cloneAssetMeta(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}
