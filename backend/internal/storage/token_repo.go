package storage

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type tokenRepo struct {
	db *bun.DB
}

// NewAPITokenRepository creates a PostgreSQL-backed APITokenRepository.
func NewAPITokenRepository(db *bun.DB) domain.APITokenRepository {
	return &tokenRepo{db: db}
}

func (r *tokenRepo) Create(ctx context.Context, token *domain.APIToken) error {
	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	token.Scopes = nonNilStrings(token.Scopes)
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.NewInsert().Model(token).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *tokenRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.APIToken, error) {
	t := new(domain.APIToken)
	err := r.db.NewSelect().Model(t).Where("at.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return t, nil
}

func (r *tokenRepo) GetByHash(ctx context.Context, tokenHash string) (*domain.APIToken, error) {
	t := new(domain.APIToken)
	err := r.db.NewSelect().Model(t).Where("at.token_hash = ?", tokenHash).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return t, nil
}

func (r *tokenRepo) List(ctx context.Context, filter domain.APITokenFilter) ([]*domain.APIToken, int64, error) {
	var tokens []*domain.APIToken
	q := r.db.NewSelect().Model(&tokens)

	if filter.UserID != nil {
		q = q.Where("at.user_id = ?", *filter.UserID)
	}
	if filter.TeamID != nil {
		q = q.Where("at.team_id = ?", *filter.TeamID)
	}
	if !filter.IncludeRevoked {
		q = q.Where("at.revoked_at IS NULL")
	}

	total, err := q.Order("at.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return tokens, int64(total), nil
}

func (r *tokenRepo) UpdateLastUsed(ctx context.Context, id uuid.UUID, usedAt time.Time) error {
	res, err := r.db.NewUpdate().
		Model((*domain.APIToken)(nil)).
		Set("last_used_at = ?", usedAt.UTC()).
		Where("id = ?", id).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *tokenRepo) Revoke(ctx context.Context, id uuid.UUID, revokedAt time.Time) (*domain.APIToken, error) {
	t := new(domain.APIToken)
	err := r.db.NewUpdate().
		Model(t).
		Set("revoked_at = COALESCE(revoked_at, ?)", revokedAt.UTC()).
		Where("id = ?", id).
		Returning("*").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return t, nil
}
