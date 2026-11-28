package storage

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type sourceRepo struct {
	db *bun.DB
}

// NewSourceRepository creates a PostgreSQL-backed SourceRepository.
func NewSourceRepository(db *bun.DB) domain.SourceRepository {
	return &sourceRepo{db: db}
}

func (r *sourceRepo) baseSourceSelect(model any) *bun.SelectQuery {
	return r.db.NewSelect().
		Model(model).
		ColumnExpr("s.*").
		ColumnExpr("COALESCE((SELECT cr.status FROM collector_runs cr WHERE cr.source_id = s.id ORDER BY cr.started_at DESC LIMIT 1), '') AS last_run_status")
}

func (r *sourceRepo) Create(ctx context.Context, source *domain.Source) error {
	if source.ID == uuid.Nil {
		source.ID = uuid.New()
	}
	if source.Region == "" {
		source.Region = "GLOBAL"
	}
	if source.TrustTier == "" {
		source.TrustTier = domain.TrustTierOfficial
	}
	if source.PriorityRank == 0 {
		source.PriorityRank = 30
	}
	source.Config = nonNilMap(source.Config)
	source.CursorState = nonNilMap(source.CursorState)
	now := time.Now().UTC()
	if source.CreatedAt.IsZero() {
		source.CreatedAt = now
	}
	if source.UpdatedAt.IsZero() {
		source.UpdatedAt = now
	}
	_, err := r.db.NewInsert().Model(source).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *sourceRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Source, error) {
	s := new(domain.Source)
	err := r.baseSourceSelect(s).Where("s.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return s, nil
}

func (r *sourceRepo) GetBySlug(ctx context.Context, slug string) (*domain.Source, error) {
	s := new(domain.Source)
	err := r.baseSourceSelect(s).Where("s.slug = ?", slug).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return s, nil
}

func (r *sourceRepo) GetByIDOrSlug(ctx context.Context, idOrSlug string) (*domain.Source, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		return r.GetByID(ctx, id)
	}
	return r.GetBySlug(ctx, idOrSlug)
}

func (r *sourceRepo) List(ctx context.Context, filter domain.SourceFilter) ([]*domain.Source, int64, error) {
	var sources []*domain.Source
	q := r.baseSourceSelect(&sources)

	if filter.Region != "" {
		q = q.Where("s.region = ?", filter.Region)
	}
	if filter.Category != "" {
		q = q.Where("s.category = ?", filter.Category)
	}
	if filter.Enabled != nil {
		q = q.Where("s.enabled = ?", *filter.Enabled)
	}

	total, err := q.Order("s.priority_rank ASC", "s.slug ASC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return sources, int64(total), nil
}

func (r *sourceRepo) Update(ctx context.Context, source *domain.Source) error {
	source.Config = nonNilMap(source.Config)
	source.CursorState = nonNilMap(source.CursorState)
	source.UpdatedAt = time.Now().UTC()

	res, err := r.db.NewUpdate().
		Model(source).
		Column("name", "category", "region", "protocol", "trust_tier", "priority_rank", "schedule_cron", "config", "enabled", "cursor_state", "last_success_at", "last_error", "updated_at").
		WherePK().
		Returning("*").
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *sourceRepo) UpdateCursorAndStatus(ctx context.Context, id uuid.UUID, cursor map[string]any, lastSuccess *time.Time, lastError string) error {
	q := r.db.NewUpdate().
		Model((*domain.Source)(nil)).
		Set("cursor_state = ?", nonNilMap(cursor)).
		Set("last_error = ?", lastError).
		Set("updated_at = ?", time.Now().UTC()).
		Where("id = ?", id)
	if lastSuccess != nil {
		q = q.Set("last_success_at = ?", lastSuccess.UTC())
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *sourceRepo) Delete(ctx context.Context, id uuid.UUID) error {
	res, err := r.db.NewDelete().Model((*domain.Source)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// CollectorRunRepository implementation.

type collectorRunRepo struct {
	db *bun.DB
}

// NewCollectorRunRepository creates a PostgreSQL-backed CollectorRunRepository.
func NewCollectorRunRepository(db *bun.DB) domain.CollectorRunRepository {
	return &collectorRunRepo{db: db}
}

func (r *collectorRunRepo) Create(ctx context.Context, run *domain.CollectorRun) error {
	if run.ID == uuid.Nil {
		run.ID = uuid.New()
	}
	if run.Status == "" {
		run.Status = domain.CollectorRunRunning
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	_, err := r.db.NewInsert().Model(run).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *collectorRunRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.CollectorRun, error) {
	run := new(domain.CollectorRun)
	err := r.db.NewSelect().
		Model(run).
		ColumnExpr("cr.*").
		ColumnExpr("s.slug AS source_slug").
		Join("JOIN sources AS s ON s.id = cr.source_id").
		Where("cr.id = ?", id).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return run, nil
}

func (r *collectorRunRepo) Update(ctx context.Context, run *domain.CollectorRun) error {
	res, err := r.db.NewUpdate().
		Model(run).
		Column("status", "finished_at", "items_fetched", "items_upserted", "error_message").
		WherePK().
		Returning("*").
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *collectorRunRepo) List(ctx context.Context, filter domain.CollectorRunFilter) ([]*domain.CollectorRun, int64, error) {
	var runs []*domain.CollectorRun
	q := r.db.NewSelect().
		Model(&runs).
		ColumnExpr("cr.*").
		ColumnExpr("s.slug AS source_slug").
		Join("JOIN sources AS s ON s.id = cr.source_id")

	if filter.SourceID != nil {
		q = q.Where("cr.source_id = ?", *filter.SourceID)
	}
	if filter.Status != "" {
		q = q.Where("cr.status = ?", filter.Status)
	}

	total, err := q.Order("cr.started_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return runs, int64(total), nil
}

func (r *collectorRunRepo) GetLatestBySource(ctx context.Context, sourceID uuid.UUID) (*domain.CollectorRun, error) {
	run := new(domain.CollectorRun)
	err := r.db.NewSelect().
		Model(run).
		ColumnExpr("cr.*").
		ColumnExpr("s.slug AS source_slug").
		Join("JOIN sources AS s ON s.id = cr.source_id").
		Where("cr.source_id = ?", sourceID).
		Order("cr.started_at DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return run, nil
}

func (r *collectorRunRepo) GetLatestBySources(ctx context.Context, sourceIDs []uuid.UUID) (map[uuid.UUID]*domain.CollectorRun, error) {
	result := make(map[uuid.UUID]*domain.CollectorRun)
	if len(sourceIDs) == 0 {
		return result, nil
	}
	var runs []*domain.CollectorRun
	err := r.db.NewSelect().
		Model(&runs).
		DistinctOn("cr.source_id").
		ColumnExpr("cr.*").
		ColumnExpr("s.slug AS source_slug").
		Join("JOIN sources AS s ON s.id = cr.source_id").
		Where("cr.source_id = ANY(?)", pgdialect.Array(sourceIDs)).
		OrderExpr("cr.source_id, cr.started_at DESC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	for _, run := range runs {
		result[run.SourceID] = run
	}
	return result, nil
}
