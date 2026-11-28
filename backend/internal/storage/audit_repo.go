package storage

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type auditRepo struct {
	db *bun.DB
}

// NewAuditLogRepository creates a PostgreSQL-backed AuditLogRepository.
func NewAuditLogRepository(db *bun.DB) domain.AuditLogRepository {
	return &auditRepo{db: db}
}

func (r *auditRepo) Create(ctx context.Context, entry *domain.AuditLog) error {
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.ActorType == "" {
		entry.ActorType = domain.ActorTypeSystem
	}
	entry.Metadata = nonNilMap(entry.Metadata)
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.NewInsert().Model(entry).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *auditRepo) List(ctx context.Context, filter domain.AuditLogFilter) ([]*domain.AuditLog, int64, error) {
	var logs []*domain.AuditLog
	q := r.db.NewSelect().
		Model(&logs).
		ColumnExpr("al.*").
		ColumnExpr("COALESCE(u.username, '') AS actor_name").
		Join("LEFT JOIN users AS u ON u.id = al.actor_id")

	if filter.ActorID != nil {
		q = q.Where("al.actor_id = ?", *filter.ActorID)
	}
	if filter.Action != "" {
		q = q.Where("al.action = ?", filter.Action)
	}
	if filter.ResourceType != "" {
		q = q.Where("al.resource_type = ?", filter.ResourceType)
	}
	if filter.ResourceID != "" {
		q = q.Where("al.resource_id = ?", filter.ResourceID)
	}
	if filter.Since != nil {
		q = q.Where("al.created_at >= ?", *filter.Since)
	}
	if filter.Until != nil {
		q = q.Where("al.created_at <= ?", *filter.Until)
	}

	total, err := q.Order("al.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return logs, int64(total), nil
}
