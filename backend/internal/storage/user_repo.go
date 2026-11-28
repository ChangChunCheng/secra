package storage

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type userRepo struct {
	db *bun.DB
}

// NewUserRepository creates a PostgreSQL-backed UserRepository.
func NewUserRepository(db *bun.DB) domain.UserRepository {
	return &userRepo{db: db}
}

func (r *userRepo) Create(ctx context.Context, user *domain.User) error {
	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	if user.OrgRole == "" {
		user.OrgRole = domain.OrgRoleMember
	}
	if user.AuthProvider == "" {
		user.AuthProvider = "local"
	}
	if user.Locale == "" {
		user.Locale = "en"
	}
	if user.Timezone == "" {
		user.Timezone = "UTC"
	}
	now := time.Now().UTC()
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	if user.UpdatedAt.IsZero() {
		user.UpdatedAt = now
	}

	_, err := r.db.NewInsert().Model(user).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *userRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	u := new(domain.User)
	err := r.db.NewSelect().Model(u).Where("u.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return u, nil
}

func (r *userRepo) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	u := new(domain.User)
	err := r.db.NewSelect().Model(u).Where("u.username = ?", username).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return u, nil
}

func (r *userRepo) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	u := new(domain.User)
	err := r.db.NewSelect().Model(u).Where("u.email = ?", email).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return u, nil
}

func (r *userRepo) List(ctx context.Context, filter domain.UserFilter) ([]*domain.User, int64, error) {
	var users []*domain.User
	q := r.db.NewSelect().Model(&users)

	if !filter.IncludeDisabled {
		q = q.Where("u.disabled_at IS NULL")
	}
	if filter.OrgRole != "" {
		q = q.Where("u.org_role = ?", filter.OrgRole)
	}
	if qStr := strings.TrimSpace(filter.Query); qStr != "" {
		like := "%" + qStr + "%"
		q = q.Where("(u.username ILIKE ? OR u.email ILIKE ?)", like, like)
	}

	total, err := q.Order("u.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return users, int64(total), nil
}

func (r *userRepo) Update(ctx context.Context, user *domain.User) error {
	user.UpdatedAt = time.Now().UTC()
	res, err := r.db.NewUpdate().
		Model(user).
		Column("username", "email", "password_hash", "org_role", "auth_provider", "external_subject", "locale", "timezone", "disabled_at", "updated_at").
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

func (r *userRepo) Delete(ctx context.Context, id uuid.UUID) error {
	res, err := r.db.NewDelete().Model((*domain.User)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *userRepo) Count(ctx context.Context) (int64, error) {
	n, err := r.db.NewSelect().Model((*domain.User)(nil)).Count(ctx)
	if err != nil {
		return 0, mapPGError(err)
	}
	return int64(n), nil
}
