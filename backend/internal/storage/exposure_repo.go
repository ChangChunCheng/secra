package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type exposureRepo struct {
	db *bun.DB
}

// NewExposureRepository creates a PostgreSQL-backed ExposureRepository.
func NewExposureRepository(db *bun.DB) domain.ExposureRepository {
	return &exposureRepo{db: db}
}

func (r *exposureRepo) Upsert(ctx context.Context, exposure *domain.Exposure) error {
	if exposure.VulnerabilityID == nil && exposure.AdvisoryID == nil {
		return fmt.Errorf("%w: exposure requires either vulnerability_id or advisory_id", domain.ErrInvalidInput)
	}
	if exposure.ID == uuid.Nil {
		exposure.ID = uuid.New()
	}
	now := time.Now().UTC()
	if exposure.FirstDetectedAt.IsZero() {
		exposure.FirstDetectedAt = now
	}
	if exposure.LastEvaluatedAt.IsZero() {
		exposure.LastEvaluatedAt = now
	}

	var q *bun.InsertQuery
	if exposure.VulnerabilityID != nil {
		q = r.db.NewInsert().
			Model(exposure).
			On("CONFLICT (asset_id, vulnerability_id) WHERE vulnerability_id IS NOT NULL DO UPDATE").
			Set("advisory_id = COALESCE(EXCLUDED.advisory_id, ex.advisory_id)").
			Set("match_confidence = EXCLUDED.match_confidence").
			Set("matched_reason = EXCLUDED.matched_reason").
			Set("last_evaluated_at = EXCLUDED.last_evaluated_at").
			Returning("*")
	} else {
		q = r.db.NewInsert().
			Model(exposure).
			On("CONFLICT (asset_id, advisory_id) WHERE vulnerability_id IS NULL AND advisory_id IS NOT NULL DO UPDATE").
			Set("match_confidence = EXCLUDED.match_confidence").
			Set("matched_reason = EXCLUDED.matched_reason").
			Set("last_evaluated_at = EXCLUDED.last_evaluated_at").
			Returning("*")
	}

	_, err := q.Exec(ctx)
	return mapPGError(err)
}

func (r *exposureRepo) baseViewSelect() *bun.SelectQuery {
	return r.db.NewSelect().
		TableExpr("exposures AS ex").
		Join("JOIN assets AS asst ON asst.id = ex.asset_id").
		Join("LEFT JOIN vulnerabilities AS v ON v.id = ex.vulnerability_id").
		Join("LEFT JOIN advisories AS a ON a.id = ex.advisory_id").
		Join(`LEFT JOIN triage_records AS tr ON tr.team_id = ex.team_id AND (
			(ex.vulnerability_id IS NOT NULL AND tr.vulnerability_id = ex.vulnerability_id)
			OR (ex.vulnerability_id IS NULL AND ex.advisory_id IS NOT NULL AND tr.advisory_id = ex.advisory_id)
		)`).
		ColumnExpr("ex.id, ex.team_id, ex.asset_id").
		ColumnExpr("asst.name AS asset_name, asst.version AS asset_version").
		ColumnExpr("ex.vulnerability_id, COALESCE(v.cve_id, '') AS cve_id").
		ColumnExpr("ex.advisory_id, COALESCE(a.title, v.title, '') AS advisory_title").
		ColumnExpr("COALESCE(v.canonical_severity, a.severity, 'UNKNOWN') AS severity").
		ColumnExpr("COALESCE(v.canonical_cvss_score, a.cvss_score) AS cvss_score").
		ColumnExpr("COALESCE(v.is_kev, FALSE) AS is_kev").
		ColumnExpr("ex.match_confidence, ex.matched_reason").
		ColumnExpr("COALESCE(tr.status, 'new') AS triage_status").
		ColumnExpr("ex.first_detected_at, ex.last_evaluated_at")
}

func (r *exposureRepo) List(ctx context.Context, filter domain.ExposureFilter) ([]*domain.ExposureView, int64, error) {
	var views []*domain.ExposureView
	q := r.baseViewSelect().Where("ex.team_id = ?", filter.TeamID)

	if filter.AssetID != nil {
		q = q.Where("ex.asset_id = ?", *filter.AssetID)
	}
	if filter.MatchConfidence != "" {
		q = q.Where("ex.match_confidence = ?", filter.MatchConfidence)
	}
	if filter.Severity != "" {
		q = q.Where("COALESCE(v.canonical_severity, a.severity, 'UNKNOWN') = ?", filter.Severity)
	}
	if filter.TriageStatus != "" {
		q = q.Where("COALESCE(tr.status, 'new') = ?", filter.TriageStatus)
	}
	if filter.IsKEV != nil {
		q = q.Where("COALESCE(v.is_kev, FALSE) = ?", *filter.IsKEV)
	}

	total, err := q.
		OrderExpr("COALESCE(v.is_kev, FALSE) DESC, ex.match_confidence ASC, ex.last_evaluated_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx, &views)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return views, int64(total), nil
}

func (r *exposureRepo) ListByVulnerabilityAndTeam(ctx context.Context, teamID, vulnerabilityID uuid.UUID) ([]*domain.ExposureView, error) {
	var views []*domain.ExposureView
	err := r.baseViewSelect().
		Where("ex.team_id = ? AND ex.vulnerability_id = ?", teamID, vulnerabilityID).
		OrderExpr("ex.match_confidence ASC, asst.name ASC").
		Scan(ctx, &views)
	if err != nil {
		return nil, mapPGError(err)
	}
	return views, nil
}

func (r *exposureRepo) DeleteByAsset(ctx context.Context, assetID uuid.UUID) error {
	_, err := r.db.NewDelete().
		Model((*domain.Exposure)(nil)).
		Where("asset_id = ?", assetID).
		Exec(ctx)
	return mapPGError(err)
}

func (r *exposureRepo) DeleteStaleForAsset(ctx context.Context, assetID uuid.UUID, evaluatedBefore time.Time) error {
	_, err := r.db.NewDelete().
		Model((*domain.Exposure)(nil)).
		Where("asset_id = ? AND last_evaluated_at < ?", assetID, evaluatedBefore.UTC()).
		Exec(ctx)
	return mapPGError(err)
}

func (r *exposureRepo) DeletePreCVEByAdvisory(ctx context.Context, advisoryID uuid.UUID) error {
	_, err := r.db.NewDelete().
		Model((*domain.Exposure)(nil)).
		Where("vulnerability_id IS NULL AND advisory_id = ?", advisoryID).
		Exec(ctx)
	return mapPGError(err)
}
