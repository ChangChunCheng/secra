package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
)

var teamSlugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// CreateTeamInput captures fields required to create an organizational Team.
type CreateTeamInput struct {
	Slug        string
	Name        string
	Description string
}

// UpdateTeamInput captures partial updates to a Team.
type UpdateTeamInput struct {
	IDOrSlug    string
	Slug        *string
	Name        *string
	Description *string
}

// TeamService manages Teams, Team memberships, and Team-scoped RBAC enforcement.
type TeamService struct {
	teams domain.TeamRepository
	users domain.UserRepository
	audit *auth.AuditLogger
}

// NewTeamService constructs a TeamService backed by Team, User, and AuditLog repositories.
func NewTeamService(
	teams domain.TeamRepository,
	users domain.UserRepository,
	auditLogs domain.AuditLogRepository,
) *TeamService {
	return &TeamService{
		teams: teams,
		users: users,
		audit: auth.NewAuditLogger(auditLogs),
	}
}

// CreateTeam creates a new Team and registers the creating user as Team Lead. Admin or Analyst only.
func (s *TeamService) CreateTeam(ctx context.Context, input CreateTeamInput) (*domain.Team, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsAnalystOrAdmin() {
		return nil, fmt.Errorf("%w: analyst or admin role required to create teams", domain.ErrForbidden)
	}

	slug, err := validateTeamSlug(input.Slug)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: team name is required", domain.ErrInvalidInput)
	}

	team := &domain.Team{
		Slug:        slug,
		Name:        name,
		Description: strings.TrimSpace(input.Description),
	}
	if err := s.teams.Create(ctx, team); err != nil {
		return nil, err
	}

	if p.UserID != uuid.Nil {
		membership := &domain.TeamMembership{
			TeamID:   team.ID,
			UserID:   p.UserID,
			TeamRole: domain.TeamRoleLead,
		}
		if err := s.teams.AddMember(ctx, membership); err != nil && !errors.Is(err, domain.ErrConflict) {
			return nil, fmt.Errorf("add creator as team lead: %w", err)
		}
	}

	hydrated, err := s.teams.GetByID(ctx, team.ID)
	if err == nil {
		team = hydrated
	}

	if err := s.audit.Record(ctx, "team.create", "team", team.ID.String(), map[string]any{
		"slug": team.Slug,
		"name": team.Name,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return team, nil
}

// GetTeam fetches a Team by UUID or slug.
func (s *TeamService) GetTeam(ctx context.Context, idOrSlug string) (*domain.Team, error) {
	if _, err := auth.MustPrincipal(ctx); err != nil {
		return nil, err
	}
	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return nil, fmt.Errorf("%w: team id or slug is required", domain.ErrInvalidInput)
	}
	return s.teams.GetByIDOrSlug(ctx, idOrSlug)
}

// ListTeams lists Teams matching query, optionally restricted to the caller's own Teams.
func (s *TeamService) ListTeams(ctx context.Context, query string, onlyMine bool, page domain.PageRequest) ([]*domain.Team, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}

	filter := domain.TeamFilter{
		Query: strings.TrimSpace(query),
		Page:  page,
	}
	if onlyMine {
		uid := p.UserID
		filter.UserID = &uid
	}

	teams, total, err := s.teams.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return teams, domain.NewPageResult(page, total), nil
}

// UpdateTeam updates a Team's slug, name, or description. Admin or Team Lead only.
func (s *TeamService) UpdateTeam(ctx context.Context, input UpdateTeamInput) (*domain.Team, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	idOrSlug := strings.TrimSpace(input.IDOrSlug)
	if idOrSlug == "" {
		return nil, fmt.Errorf("%w: team id is required", domain.ErrInvalidInput)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}

	allowed, err := s.isAdminOrTeamLead(ctx, p, team.ID)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: admin or team lead role required to update team", domain.ErrForbidden)
	}

	changed := make([]string, 0, 3)
	if input.Slug != nil {
		slug, err := validateTeamSlug(*input.Slug)
		if err != nil {
			return nil, err
		}
		team.Slug = slug
		changed = append(changed, "slug")
	}
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: team name must not be empty", domain.ErrInvalidInput)
		}
		team.Name = name
		changed = append(changed, "name")
	}
	if input.Description != nil {
		team.Description = strings.TrimSpace(*input.Description)
		changed = append(changed, "description")
	}

	if err := s.teams.Update(ctx, team); err != nil {
		return nil, err
	}

	hydrated, err := s.teams.GetByID(ctx, team.ID)
	if err == nil {
		team = hydrated
	}

	if err := s.audit.Record(ctx, "team.update", "team", team.ID.String(), map[string]any{
		"changed_fields": changed,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}
	return team, nil
}

// DeleteTeam deletes a Team and cascades its memberships. Admin only.
func (s *TeamService) DeleteTeam(ctx context.Context, idOrSlug string) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return fmt.Errorf("%w: admin role required to delete team", domain.ErrForbidden)
	}
	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return fmt.Errorf("%w: team id is required", domain.ErrInvalidInput)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, idOrSlug)
	if err != nil {
		return err
	}

	if err := s.teams.Delete(ctx, team.ID); err != nil {
		return err
	}

	if err := s.audit.Record(ctx, "team.delete", "team", team.ID.String(), map[string]any{
		"slug": team.Slug,
		"name": team.Name,
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

// ListTeamMembers lists members of a Team. Allowed for Admin/Analyst or existing members of the Team.
func (s *TeamService) ListTeamMembers(ctx context.Context, teamIDOrSlug string, page domain.PageRequest) ([]*domain.TeamMemberView, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	teamIDOrSlug = strings.TrimSpace(teamIDOrSlug)
	if teamIDOrSlug == "" {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, teamIDOrSlug)
	if err != nil {
		return nil, domain.PageResult{}, err
	}

	if !p.IsAnalystOrAdmin() {
		if _, err := s.teams.GetMembership(ctx, team.ID, p.UserID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.PageResult{}, fmt.Errorf("%w: must be team member, analyst, or admin to list team members", domain.ErrForbidden)
			}
			return nil, domain.PageResult{}, err
		}
	}

	members, total, err := s.teams.ListMembers(ctx, team.ID, page)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return members, domain.NewPageResult(page, total), nil
}

// AddTeamMember adds a user to a Team with a TeamRole. Admin or Team Lead only.
func (s *TeamService) AddTeamMember(ctx context.Context, teamIDOrSlug string, userID uuid.UUID, role domain.TeamRole) (*domain.TeamMemberView, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	teamIDOrSlug = strings.TrimSpace(teamIDOrSlug)
	if teamIDOrSlug == "" || userID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and user_id are required", domain.ErrInvalidInput)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, teamIDOrSlug)
	if err != nil {
		return nil, err
	}

	allowed, err := s.isAdminOrTeamLead(ctx, p, team.ID)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: admin or team lead role required to add members", domain.ErrForbidden)
	}

	if role == "" {
		role = domain.TeamRoleMember
	}
	if !role.IsValid() {
		return nil, fmt.Errorf("%w: invalid team_role %q", domain.ErrInvalidInput, role)
	}

	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	membership := &domain.TeamMembership{
		TeamID:   team.ID,
		UserID:   user.ID,
		TeamRole: role,
	}
	if err := s.teams.AddMember(ctx, membership); err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "team.member.add", "team", team.ID.String(), map[string]any{
		"user_id":   user.ID.String(),
		"username":  user.Username,
		"team_role": string(membership.TeamRole),
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return &domain.TeamMemberView{
		TeamID:   team.ID,
		UserID:   user.ID,
		Username: user.Username,
		Email:    user.Email,
		OrgRole:  user.OrgRole,
		TeamRole: membership.TeamRole,
		JoinedAt: membership.CreatedAt,
	}, nil
}

// UpdateTeamMemberRole updates an existing member's TeamRole. Admin or Team Lead only.
func (s *TeamService) UpdateTeamMemberRole(ctx context.Context, teamIDOrSlug string, userID uuid.UUID, role domain.TeamRole) (*domain.TeamMemberView, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	teamIDOrSlug = strings.TrimSpace(teamIDOrSlug)
	if teamIDOrSlug == "" || userID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and user_id are required", domain.ErrInvalidInput)
	}
	if !role.IsValid() {
		return nil, fmt.Errorf("%w: invalid team_role %q", domain.ErrInvalidInput, role)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, teamIDOrSlug)
	if err != nil {
		return nil, err
	}

	allowed, err := s.isAdminOrTeamLead(ctx, p, team.ID)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: admin or team lead role required to update member roles", domain.ErrForbidden)
	}

	if err := s.teams.UpdateMemberRole(ctx, team.ID, userID, role); err != nil {
		return nil, err
	}

	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	membership, err := s.teams.GetMembership(ctx, team.ID, userID)
	if err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "team.member.update_role", "team", team.ID.String(), map[string]any{
		"user_id":   userID.String(),
		"team_role": string(role),
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return &domain.TeamMemberView{
		TeamID:   team.ID,
		UserID:   user.ID,
		Username: user.Username,
		Email:    user.Email,
		OrgRole:  user.OrgRole,
		TeamRole: membership.TeamRole,
		JoinedAt: membership.CreatedAt,
	}, nil
}

// RemoveTeamMember removes a user from a Team. Admin or Team Lead only.
func (s *TeamService) RemoveTeamMember(ctx context.Context, teamIDOrSlug string, userID uuid.UUID) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	teamIDOrSlug = strings.TrimSpace(teamIDOrSlug)
	if teamIDOrSlug == "" || userID == uuid.Nil {
		return fmt.Errorf("%w: team_id and user_id are required", domain.ErrInvalidInput)
	}

	team, err := s.teams.GetByIDOrSlug(ctx, teamIDOrSlug)
	if err != nil {
		return err
	}

	allowed, err := s.isAdminOrTeamLead(ctx, p, team.ID)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("%w: admin or team lead role required to remove members", domain.ErrForbidden)
	}

	if err := s.teams.RemoveMember(ctx, team.ID, userID); err != nil {
		return err
	}

	if err := s.audit.Record(ctx, "team.member.remove", "team", team.ID.String(), map[string]any{
		"user_id": userID.String(),
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

func (s *TeamService) isAdminOrTeamLead(ctx context.Context, p *auth.Principal, teamID uuid.UUID) (bool, error) {
	if p.IsAdmin() {
		return true, nil
	}
	if p.IsAgent() {
		return false, nil
	}
	membership, err := s.teams.GetMembership(ctx, teamID, p.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return membership.TeamRole == domain.TeamRoleLead, nil
}

func validateTeamSlug(raw string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if slug == "" || len(slug) > 64 || !teamSlugRE.MatchString(slug) {
		return "", fmt.Errorf("%w: team slug must be 1-64 lowercase alphanumeric characters or hyphens", domain.ErrInvalidInput)
	}
	return slug, nil
}
