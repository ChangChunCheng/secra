package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type triageRepo struct {
	db *bun.DB
}

// NewTriageRepository creates a PostgreSQL-backed TriageRepository.
func NewTriageRepository(db *bun.DB) domain.TriageRepository {
	return &triageRepo{db: db}
}

func (r *triageRepo) UpsertRecord(ctx context.Context, record *domain.TriageRecord) (*domain.TriageRecord, error) {
	if record.VulnerabilityID == nil && record.AdvisoryID == nil {
		return nil, fmt.Errorf("%w: triage record requires either vulnerability_id or advisory_id", domain.ErrInvalidInput)
	}
	if record.ID == uuid.Nil {
		record.ID = uuid.New()
	}
	if record.Status == "" {
		record.Status = domain.TriageStatusNew
	}
	now := time.Now().UTC()
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}
	record.UpdatedAt = now

	var q *bun.InsertQuery
	if record.VulnerabilityID != nil {
		q = r.db.NewInsert().
			Model(record).
			On("CONFLICT (team_id, vulnerability_id) WHERE vulnerability_id IS NOT NULL DO UPDATE").
			Set("status = EXCLUDED.status").
			Set("updated_by_id = EXCLUDED.updated_by_id").
			Set("updated_at = EXCLUDED.updated_at").
			Returning("*")
	} else {
		q = r.db.NewInsert().
			Model(record).
			On("CONFLICT (team_id, advisory_id) WHERE vulnerability_id IS NULL AND advisory_id IS NOT NULL DO UPDATE").
			Set("status = EXCLUDED.status").
			Set("updated_by_id = EXCLUDED.updated_by_id").
			Set("updated_at = EXCLUDED.updated_at").
			Returning("*")
	}

	if _, err := q.Exec(ctx); err != nil {
		return nil, mapPGError(err)
	}
	return record, nil
}

func (r *triageRepo) GetByVulnerability(ctx context.Context, teamID, vulnerabilityID uuid.UUID) (*domain.TriageRecord, error) {
	rec := new(domain.TriageRecord)
	err := r.db.NewSelect().
		Model(rec).
		ColumnExpr("tr.*").
		ColumnExpr("COALESCE(u.username, '') AS updated_by_name").
		Join("LEFT JOIN users AS u ON u.id = tr.updated_by_id").
		Where("tr.team_id = ? AND tr.vulnerability_id = ?", teamID, vulnerabilityID).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return rec, nil
}

func (r *triageRepo) GetByAdvisory(ctx context.Context, teamID, advisoryID uuid.UUID) (*domain.TriageRecord, error) {
	rec := new(domain.TriageRecord)
	err := r.db.NewSelect().
		Model(rec).
		ColumnExpr("tr.*").
		ColumnExpr("COALESCE(u.username, '') AS updated_by_name").
		Join("LEFT JOIN users AS u ON u.id = tr.updated_by_id").
		Where("tr.team_id = ? AND tr.vulnerability_id IS NULL AND tr.advisory_id = ?", teamID, advisoryID).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return rec, nil
}

func (r *triageRepo) AddNote(ctx context.Context, note *domain.TriageNote) error {
	if note.ID == uuid.Nil {
		note.ID = uuid.New()
	}
	if note.AuthorType == "" {
		note.AuthorType = domain.ActorTypeUser
	}
	if note.CreatedAt.IsZero() {
		note.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.NewInsert().Model(note).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *triageRepo) ListNotes(ctx context.Context, triageRecordID uuid.UUID, page domain.PageRequest) ([]*domain.TriageNote, int64, error) {
	var notes []*domain.TriageNote
	total, err := r.db.NewSelect().
		Model(&notes).
		ColumnExpr("tn.*").
		ColumnExpr("COALESCE(u.username, '') AS author_name").
		Join("LEFT JOIN users AS u ON u.id = tn.author_id").
		Where("tn.triage_record_id = ?", triageRecordID).
		Order("tn.created_at ASC").
		Limit(page.Limit()).
		Offset(page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return notes, int64(total), nil
}
