package storage

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type teamRepo struct {
	db *bun.DB
}

// NewTeamRepository creates a PostgreSQL-backed TeamRepository.
func NewTeamRepository(db *bun.DB) domain.TeamRepository {
	return &teamRepo{db: db}
}

func (r *teamRepo) Create(ctx context.Context, team *domain.Team) error {
	if team.ID == uuid.Nil {
		team.ID = uuid.New()
	}
	now := time.Now().UTC()
	if team.CreatedAt.IsZero() {
		team.CreatedAt = now
	}
	if team.UpdatedAt.IsZero() {
		team.UpdatedAt = now
	}
	_, err := r.db.NewInsert().Model(team).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *teamRepo) baseTeamSelect(model any) *bun.SelectQuery {
	return r.db.NewSelect().
		Model(model).
		ColumnExpr("t.*").
		ColumnExpr("(SELECT COUNT(*) FROM team_memberships tm WHERE tm.team_id = t.id) AS member_count").
		ColumnExpr("(SELECT COUNT(*) FROM assets a WHERE a.team_id = t.id) AS asset_count")
}

func (r *teamRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Team, error) {
	team := new(domain.Team)
	err := r.baseTeamSelect(team).Where("t.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return team, nil
}

func (r *teamRepo) GetBySlug(ctx context.Context, slug string) (*domain.Team, error) {
	team := new(domain.Team)
	err := r.baseTeamSelect(team).Where("t.slug = ?", slug).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return team, nil
}

func (r *teamRepo) GetByIDOrSlug(ctx context.Context, idOrSlug string) (*domain.Team, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		return r.GetByID(ctx, id)
	}
	return r.GetBySlug(ctx, idOrSlug)
}

func (r *teamRepo) List(ctx context.Context, filter domain.TeamFilter) ([]*domain.Team, int64, error) {
	var teams []*domain.Team
	q := r.baseTeamSelect(&teams)

	if filter.UserID != nil {
		q = q.Where("EXISTS (SELECT 1 FROM team_memberships tm WHERE tm.team_id = t.id AND tm.user_id = ?)", *filter.UserID)
	}
	if qStr := strings.TrimSpace(filter.Query); qStr != "" {
		like := "%" + qStr + "%"
		q = q.Where("(t.slug ILIKE ? OR t.name ILIKE ? OR t.description ILIKE ?)", like, like, like)
	}

	total, err := q.Order("t.name ASC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return teams, int64(total), nil
}

func (r *teamRepo) Update(ctx context.Context, team *domain.Team) error {
	team.UpdatedAt = time.Now().UTC()
	res, err := r.db.NewUpdate().
		Model(team).
		Column("slug", "name", "description", "updated_at").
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

func (r *teamRepo) Delete(ctx context.Context, id uuid.UUID) error {
	res, err := r.db.NewDelete().Model((*domain.Team)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *teamRepo) AddMember(ctx context.Context, membership *domain.TeamMembership) error {
	if membership.TeamRole == "" {
		membership.TeamRole = domain.TeamRoleMember
	}
	if membership.CreatedAt.IsZero() {
		membership.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.NewInsert().Model(membership).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *teamRepo) UpdateMemberRole(ctx context.Context, teamID, userID uuid.UUID, role domain.TeamRole) error {
	res, err := r.db.NewUpdate().
		Model((*domain.TeamMembership)(nil)).
		Set("team_role = ?", role).
		Where("team_id = ? AND user_id = ?", teamID, userID).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *teamRepo) RemoveMember(ctx context.Context, teamID, userID uuid.UUID) error {
	res, err := r.db.NewDelete().
		Model((*domain.TeamMembership)(nil)).
		Where("team_id = ? AND user_id = ?", teamID, userID).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *teamRepo) GetMembership(ctx context.Context, teamID, userID uuid.UUID) (*domain.TeamMembership, error) {
	m := new(domain.TeamMembership)
	err := r.db.NewSelect().Model(m).Where("tm.team_id = ? AND tm.user_id = ?", teamID, userID).Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return m, nil
}

func (r *teamRepo) ListMembers(ctx context.Context, teamID uuid.UUID, page domain.PageRequest) ([]*domain.TeamMemberView, int64, error) {
	var members []*domain.TeamMemberView
	total, err := r.db.NewSelect().
		TableExpr("team_memberships AS tm").
		Join("JOIN users AS u ON u.id = tm.user_id").
		ColumnExpr("tm.team_id, tm.user_id, u.username, u.email, u.org_role, tm.team_role, tm.created_at AS joined_at").
		Where("tm.team_id = ?", teamID).
		Order("tm.created_at ASC").
		Limit(page.Limit()).
		Offset(page.Offset()).
		ScanAndCount(ctx, &members)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return members, int64(total), nil
}

func (r *teamRepo) ListUserTeams(ctx context.Context, userID uuid.UUID) ([]*domain.UserTeamSummary, error) {
	var summaries []*domain.UserTeamSummary
	err := r.db.NewSelect().
		TableExpr("team_memberships AS tm").
		Join("JOIN teams AS t ON t.id = tm.team_id").
		ColumnExpr("t.id AS team_id, t.slug AS team_slug, t.name AS team_name, tm.team_role").
		Where("tm.user_id = ?", userID).
		Order("t.name ASC").
		Scan(ctx, &summaries)
	if err != nil {
		return nil, mapPGError(err)
	}
	return summaries, nil
}
