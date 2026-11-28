package storage

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type advisoryRepo struct {
	db *bun.DB
}

// NewAdvisoryRepository creates a PostgreSQL-backed AdvisoryRepository.
func NewAdvisoryRepository(db *bun.DB) domain.AdvisoryRepository {
	return &advisoryRepo{db: db}
}

func (r *advisoryRepo) baseSelect(model any) *bun.SelectQuery {
	return r.db.NewSelect().
		Model(model).
		ColumnExpr("a.*").
		ColumnExpr("s.slug AS source_slug").
		ColumnExpr("s.name AS source_name").
		ColumnExpr("s.priority_rank AS source_priority").
		ColumnExpr("COALESCE(u.username, '') AS submitted_by_name").
		ColumnExpr(`COALESCE((
			SELECT ARRAY_AGG(v.cve_id ORDER BY v.cve_id)
			FROM advisory_vulnerabilities av
			JOIN vulnerabilities v ON v.id = av.vulnerability_id
			WHERE av.advisory_id = a.id
		), '{}') AS cve_ids`).
		Join("JOIN sources AS s ON s.id = a.source_id").
		Join("LEFT JOIN users AS u ON u.id = a.submitted_by_id")
}

func (r *advisoryRepo) Upsert(ctx context.Context, adv *domain.Advisory) error {
	if adv.ID == uuid.Nil {
		adv.ID = uuid.New()
	}
	if adv.Region == "" {
		adv.Region = "GLOBAL"
	}
	if adv.Severity == "" {
		adv.Severity = domain.SeverityUnknown
	}
	if adv.TrustTier == "" {
		adv.TrustTier = domain.TrustTierOfficial
	}
	if adv.ReviewStatus == "" {
		adv.ReviewStatus = domain.ReviewStatusPublished
	}
	if adv.SubmittedByType == "" {
		adv.SubmittedByType = domain.SubmittedByCollector
	}
	adv.RawPayload = nonNilJSON(adv.RawPayload)
	adv.Tags = nonNilStrings(adv.Tags)
	now := time.Now().UTC()
	if adv.CreatedAt.IsZero() {
		adv.CreatedAt = now
	}
	if adv.UpdatedAt.IsZero() {
		adv.UpdatedAt = now
	}

	_, err := r.db.NewInsert().
		Model(adv).
		On("CONFLICT (source_id, external_id) DO UPDATE").
		Set("region = EXCLUDED.region").
		Set("title = EXCLUDED.title").
		Set("summary = EXCLUDED.summary").
		Set("content_markdown = EXCLUDED.content_markdown").
		Set("raw_payload = EXCLUDED.raw_payload").
		Set("source_url = EXCLUDED.source_url").
		Set("severity = EXCLUDED.severity").
		Set("cvss_score = EXCLUDED.cvss_score").
		Set("cvss_vector = EXCLUDED.cvss_vector").
		Set("remediation = EXCLUDED.remediation").
		Set("tags = EXCLUDED.tags").
		Set("trust_tier = EXCLUDED.trust_tier").
		Set("review_status = EXCLUDED.review_status").
		Set("review_note = EXCLUDED.review_note").
		Set("published_at = COALESCE(EXCLUDED.published_at, a.published_at)").
		Set("updated_at = EXCLUDED.updated_at").
		Set("content_hash = EXCLUDED.content_hash").
		Returning("*").
		Exec(ctx)
	return mapPGError(err)
}

func (r *advisoryRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Advisory, error) {
	adv := new(domain.Advisory)
	err := r.baseSelect(adv).Where("a.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return adv, nil
}

func (r *advisoryRepo) GetBySourceExternalID(ctx context.Context, sourceID uuid.UUID, externalID string) (*domain.Advisory, error) {
	adv := new(domain.Advisory)
	err := r.baseSelect(adv).Where("a.source_id = ? AND a.external_id = ?", sourceID, externalID).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return adv, nil
}

func (r *advisoryRepo) List(ctx context.Context, filter domain.AdvisoryFilter) ([]*domain.Advisory, int64, error) {
	var advs []*domain.Advisory
	q := r.baseSelect(&advs)

	if qStr := strings.TrimSpace(filter.Query); qStr != "" {
		like := "%" + qStr + "%"
		q = q.Where("(a.search_tsv @@ plainto_tsquery('simple', ?) OR a.external_id ILIKE ? OR a.title ILIKE ? OR a.summary ILIKE ?)",
			qStr, like, like, like)
	}
	if filter.Region != "" {
		q = q.Where("a.region = ?", filter.Region)
	}
	if filter.SourceSlug != "" {
		q = q.Where("s.slug = ?", filter.SourceSlug)
	}
	if filter.Severity != "" {
		q = q.Where("a.severity = ?", filter.Severity)
	}
	if filter.ReviewStatus != "" {
		q = q.Where("a.review_status = ?", filter.ReviewStatus)
	}
	if filter.HasCVE != nil {
		if *filter.HasCVE {
			q = q.Where("EXISTS (SELECT 1 FROM advisory_vulnerabilities av WHERE av.advisory_id = a.id)")
		} else {
			q = q.Where("NOT EXISTS (SELECT 1 FROM advisory_vulnerabilities av WHERE av.advisory_id = a.id)")
		}
	}
	if filter.PublishedAfter != nil {
		q = q.Where("a.published_at >= ?", *filter.PublishedAfter)
	}
	if filter.PublishedBefore != nil {
		q = q.Where("a.published_at <= ?", *filter.PublishedBefore)
	}

	total, err := q.
		OrderExpr("a.published_at DESC NULLS LAST, a.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return advs, int64(total), nil
}

func (r *advisoryRepo) UpdateReviewStatus(ctx context.Context, id uuid.UUID, status domain.ReviewStatus, reviewedBy uuid.UUID, note string) (*domain.Advisory, error) {
	now := time.Now().UTC()
	q := r.db.NewUpdate().
		Model((*domain.Advisory)(nil)).
		Set("review_status = ?", status).
		Set("reviewed_by_id = ?", reviewedBy).
		Set("review_note = ?", note).
		Set("updated_at = ?", now).
		Where("id = ?", id)
	if status == domain.ReviewStatusPublished {
		q = q.Set("published_at = COALESCE(published_at, ?)", now)
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, domain.ErrNotFound
	}
	return r.GetByID(ctx, id)
}

func (r *advisoryRepo) LinkVulnerabilities(ctx context.Context, advisoryID uuid.UUID, vulnerabilityIDs []uuid.UUID) error {
	if len(vulnerabilityIDs) == 0 {
		return nil
	}
	now := time.Now().UTC()
	links := make([]domain.AdvisoryVulnerability, 0, len(vulnerabilityIDs))
	for _, vid := range vulnerabilityIDs {
		links = append(links, domain.AdvisoryVulnerability{
			AdvisoryID:      advisoryID,
			VulnerabilityID: vid,
			CreatedAt:       now,
		})
	}
	_, err := r.db.NewInsert().
		Model(&links).
		On("CONFLICT (advisory_id, vulnerability_id) DO NOTHING").
		Exec(ctx)
	return mapPGError(err)
}

func (r *advisoryRepo) ReplaceVulnerabilityLinks(ctx context.Context, advisoryID uuid.UUID, vulnerabilityIDs []uuid.UUID) error {
	return mapPGError(r.db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewDelete().
			Model((*domain.AdvisoryVulnerability)(nil)).
			Where("advisory_id = ?", advisoryID).
			Exec(ctx); err != nil {
			return err
		}
		if len(vulnerabilityIDs) == 0 {
			return nil
		}
		now := time.Now().UTC()
		links := make([]domain.AdvisoryVulnerability, 0, len(vulnerabilityIDs))
		for _, vid := range vulnerabilityIDs {
			links = append(links, domain.AdvisoryVulnerability{
				AdvisoryID:      advisoryID,
				VulnerabilityID: vid,
				CreatedAt:       now,
			})
		}
		_, err := tx.NewInsert().
			Model(&links).
			On("CONFLICT (advisory_id, vulnerability_id) DO NOTHING").
			Exec(ctx)
		return err
	}))
}

func (r *advisoryRepo) ListByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*domain.Advisory, error) {
	var advs []*domain.Advisory
	err := r.baseSelect(&advs).
		Join("JOIN advisory_vulnerabilities AS av ON av.advisory_id = a.id").
		Where("av.vulnerability_id = ?", vulnerabilityID).
		OrderExpr("a.published_at ASC NULLS LAST, a.created_at ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return advs, nil
}

func (r *advisoryRepo) ListCVEIDsByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]string, error) {
	var cves []string
	err := r.db.NewSelect().
		TableExpr("advisory_vulnerabilities AS av").
		Join("JOIN vulnerabilities AS v ON v.id = av.vulnerability_id").
		ColumnExpr("v.cve_id").
		Where("av.advisory_id = ?", advisoryID).
		Order("v.cve_id ASC").
		Scan(ctx, &cves)
	if err != nil {
		return nil, mapPGError(err)
	}
	return nonNilStrings(cves), nil
}

func (r *advisoryRepo) ReplaceAffectedPackages(ctx context.Context, advisoryID uuid.UUID, pkgs []*domain.AffectedPackage) error {
	return mapPGError(r.db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewDelete().
			Model((*domain.AffectedPackage)(nil)).
			Where("advisory_id = ?", advisoryID).
			Exec(ctx); err != nil {
			return err
		}
		if len(pkgs) == 0 {
			return nil
		}
		for _, p := range pkgs {
			if p.ID == uuid.Nil {
				p.ID = uuid.New()
			}
			p.AdvisoryID = advisoryID
			if p.VersionScheme == "" {
				p.VersionScheme = domain.VersionSchemeUnknown
			}
		}
		_, err := tx.NewInsert().Model(&pkgs).Exec(ctx)
		return err
	}))
}

func (r *advisoryRepo) ListAffectedPackagesByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]*domain.AffectedPackage, error) {
	var pkgs []*domain.AffectedPackage
	err := r.db.NewSelect().
		Model(&pkgs).
		Where("ap.advisory_id = ?", advisoryID).
		Order("ap.vendor_norm ASC", "ap.product_norm ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return pkgs, nil
}

func (r *advisoryRepo) ListAffectedPackagesByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*domain.AffectedPackage, error) {
	var pkgs []*domain.AffectedPackage
	err := r.db.NewSelect().
		Model(&pkgs).
		Where(`ap.vulnerability_id = ? OR EXISTS (
			SELECT 1 FROM advisory_vulnerabilities av
			JOIN advisories a ON a.id = av.advisory_id
			WHERE av.advisory_id = ap.advisory_id
			  AND av.vulnerability_id = ?
			  AND a.review_status = 'published'
		)`, vulnerabilityID, vulnerabilityID).
		Order("ap.vendor_norm ASC", "ap.product_norm ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return pkgs, nil
}

func (r *advisoryRepo) ReplaceReferences(ctx context.Context, advisoryID uuid.UUID, refs []*domain.AdvisoryReference) error {
	return mapPGError(r.db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewDelete().
			Model((*domain.AdvisoryReference)(nil)).
			Where("advisory_id = ?", advisoryID).
			Exec(ctx); err != nil {
			return err
		}
		if len(refs) == 0 {
			return nil
		}
		for _, ref := range refs {
			if ref.ID == uuid.Nil {
				ref.ID = uuid.New()
			}
			ref.AdvisoryID = advisoryID
			ref.Tags = nonNilStrings(ref.Tags)
		}
		_, err := tx.NewInsert().Model(&refs).Exec(ctx)
		return err
	}))
}

func (r *advisoryRepo) ListReferencesByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]*domain.AdvisoryReference, error) {
	var refs []*domain.AdvisoryReference
	err := r.db.NewSelect().
		Model(&refs).
		Where("ar.advisory_id = ?", advisoryID).
		Order("ar.url ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return refs, nil
}

func (r *advisoryRepo) ListReferencesByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*domain.AdvisoryReference, error) {
	var refs []*domain.AdvisoryReference
	err := r.db.NewSelect().
		Model(&refs).
		Join("JOIN advisory_vulnerabilities AS av ON av.advisory_id = ar.advisory_id").
		Join("JOIN advisories AS a ON a.id = ar.advisory_id").
		Where("av.vulnerability_id = ? AND a.review_status = 'published'", vulnerabilityID).
		Order("ar.url ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return refs, nil
}
