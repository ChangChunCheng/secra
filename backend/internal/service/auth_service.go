package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// LoginResult holds the issued JWT session token and authenticated User profile.
type LoginResult struct {
	AccessToken string
	ExpiresAt   time.Time
	User        *domain.User
}

// CreateUserInput captures fields required to create a new local SECRA user.
type CreateUserInput struct {
	Username string
	Email    string
	Password string
	OrgRole  domain.OrgRole
	Locale   string
	Timezone string
}

// UpdateUserInput captures partial updates to an existing user account.
type UpdateUserInput struct {
	ID       uuid.UUID
	Email    *string
	Password *string
	OrgRole  *domain.OrgRole
	Locale   *string
	Timezone *string
	Disabled *bool
}

// CreateAPITokenInput captures parameters for minting a new Scoped API Token.
type CreateAPITokenInput struct {
	Name      string
	TeamID    *uuid.UUID
	Scopes    []string
	ExpiresAt *time.Time
}

// CreateAPITokenResult returns the one-time plaintext token alongside its stored metadata.
type CreateAPITokenResult struct {
	PlaintextToken string
	Token          *domain.APIToken
}

// AuthService orchestrates authentication, user management, Scoped API Tokens, and audit log queries.
type AuthService struct {
	provider     auth.AuthProvider
	jwtManager   *auth.JWTManager
	tokenManager *auth.TokenManager
	users        domain.UserRepository
	teams        domain.TeamRepository
	tokens       domain.APITokenRepository
	auditLogs    domain.AuditLogRepository
	audit        *auth.AuditLogger
}

// NewAuthService constructs an AuthService with its required repositories and auth components.
func NewAuthService(
	provider auth.AuthProvider,
	jwtManager *auth.JWTManager,
	tokenManager *auth.TokenManager,
	users domain.UserRepository,
	teams domain.TeamRepository,
	tokens domain.APITokenRepository,
	auditLogs domain.AuditLogRepository,
) *AuthService {
	return &AuthService{
		provider:     provider,
		jwtManager:   jwtManager,
		tokenManager: tokenManager,
		users:        users,
		teams:        teams,
		tokens:       tokens,
		auditLogs:    auditLogs,
		audit:        auth.NewAuditLogger(auditLogs),
	}
}

// Login authenticates a user via AuthProvider, issues a session JWT, and records an audit event.
func (s *AuthService) Login(ctx context.Context, usernameOrEmail, password string) (*LoginResult, error) {
	if strings.TrimSpace(usernameOrEmail) == "" || password == "" {
		return nil, fmt.Errorf("%w: username and password are required", domain.ErrInvalidInput)
	}

	user, err := s.provider.Authenticate(ctx, usernameOrEmail, password)
	if err != nil {
		return nil, err
	}

	token, expiresAt, err := s.jwtManager.Issue(user)
	if err != nil {
		return nil, err
	}

	loginCtx := auth.WithPrincipal(ctx, &auth.Principal{
		ActorType: domain.ActorTypeUser,
		UserID:    user.ID,
		Username:  user.Username,
		OrgRole:   user.OrgRole,
	})
	_ = s.audit.Record(loginCtx, "auth.login", "user", user.ID.String(), map[string]any{
		"username":      user.Username,
		"auth_provider": s.provider.Name(),
	})

	return &LoginResult{
		AccessToken: token,
		ExpiresAt:   expiresAt,
		User:        user,
	}, nil
}

// GetMe returns the authenticated user's profile and Team memberships.
func (s *AuthService) GetMe(ctx context.Context) (*domain.User, []*domain.UserTeamSummary, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, nil, err
	}

	user, err := s.users.GetByID(ctx, p.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil, domain.ErrUnauthorized
		}
		return nil, nil, err
	}
	if user.DisabledAt != nil {
		return nil, nil, fmt.Errorf("%w: user account is disabled", domain.ErrUnauthorized)
	}

	summaries, err := s.teams.ListUserTeams(ctx, user.ID)
	if err != nil {
		return nil, nil, err
	}
	return user, summaries, nil
}

// CreateUser creates a new local user account. Admin only.
func (s *AuthService) CreateUser(ctx context.Context, input CreateUserInput) (*domain.User, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsAdmin() {
		return nil, fmt.Errorf("%w: admin role required to create users", domain.ErrForbidden)
	}

	username := strings.TrimSpace(input.Username)
	email := strings.TrimSpace(input.Email)
	if username == "" {
		return nil, fmt.Errorf("%w: username is required", domain.ErrInvalidInput)
	}
	if email == "" || !strings.Contains(email, "@") {
		return nil, fmt.Errorf("%w: valid email is required", domain.ErrInvalidInput)
	}
	if input.Password == "" {
		return nil, fmt.Errorf("%w: password is required", domain.ErrInvalidInput)
	}

	orgRole := input.OrgRole
	if orgRole == "" {
		orgRole = domain.OrgRoleMember
	}
	if !orgRole.IsValid() {
		return nil, fmt.Errorf("%w: invalid org_role %q", domain.ErrInvalidInput, orgRole)
	}

	passwordHash, err := auth.HashPassword(input.Password)
	if err != nil {
		return nil, err
	}

	locale := strings.TrimSpace(input.Locale)
	if locale == "" {
		locale = "en"
	}
	timezone := strings.TrimSpace(input.Timezone)
	if timezone == "" {
		timezone = "UTC"
	}

	user := &domain.User{
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
		OrgRole:      orgRole,
		AuthProvider: auth.AuthProviderLocal,
		Locale:       locale,
		Timezone:     timezone,
	}
	if err := s.users.Create(ctx, user); err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "user.create", "user", user.ID.String(), map[string]any{
		"username": user.Username,
		"email":    user.Email,
		"org_role": string(user.OrgRole),
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return user, nil
}

// ListUsers returns paginated user accounts. Admin or Analyst only.
func (s *AuthService) ListUsers(ctx context.Context, filter domain.UserFilter) ([]*domain.User, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	if !p.IsAnalystOrAdmin() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: analyst or admin role required to list users", domain.ErrForbidden)
	}
	if filter.OrgRole != "" && !filter.OrgRole.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid org_role %q", domain.ErrInvalidInput, filter.OrgRole)
	}

	users, total, err := s.users.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return users, domain.NewPageResult(filter.Page, total), nil
}

// UpdateUser updates an existing user account.
// Admins may modify any field on any user; non-admin users may only update their own locale, timezone, and password.
func (s *AuthService) UpdateUser(ctx context.Context, input UpdateUserInput) (*domain.User, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if input.ID == uuid.Nil {
		return nil, fmt.Errorf("%w: user id is required", domain.ErrInvalidInput)
	}

	isAdmin := p.IsAdmin()
	if !isAdmin {
		if p.IsAgent() || p.UserID != input.ID {
			return nil, fmt.Errorf("%w: insufficient permissions to update user", domain.ErrForbidden)
		}
		if input.Email != nil || input.OrgRole != nil || input.Disabled != nil {
			return nil, fmt.Errorf("%w: only admins may change email, org_role, or disabled status", domain.ErrForbidden)
		}
	}

	user, err := s.users.GetByID(ctx, input.ID)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, 6)
	if input.Email != nil {
		email := strings.TrimSpace(*input.Email)
		if email == "" || !strings.Contains(email, "@") {
			return nil, fmt.Errorf("%w: valid email is required", domain.ErrInvalidInput)
		}
		user.Email = email
		changed = append(changed, "email")
	}
	if input.Password != nil {
		if *input.Password == "" {
			return nil, fmt.Errorf("%w: password must not be empty", domain.ErrInvalidInput)
		}
		hash, err := auth.HashPassword(*input.Password)
		if err != nil {
			return nil, err
		}
		user.PasswordHash = hash
		changed = append(changed, "password")
	}
	if input.OrgRole != nil {
		if !input.OrgRole.IsValid() {
			return nil, fmt.Errorf("%w: invalid org_role %q", domain.ErrInvalidInput, *input.OrgRole)
		}
		user.OrgRole = *input.OrgRole
		changed = append(changed, "org_role")
	}
	if input.Locale != nil {
		locale := strings.TrimSpace(*input.Locale)
		if locale == "" {
			return nil, fmt.Errorf("%w: locale must not be empty", domain.ErrInvalidInput)
		}
		user.Locale = locale
		changed = append(changed, "locale")
	}
	if input.Timezone != nil {
		tz := strings.TrimSpace(*input.Timezone)
		if tz == "" {
			return nil, fmt.Errorf("%w: timezone must not be empty", domain.ErrInvalidInput)
		}
		user.Timezone = tz
		changed = append(changed, "timezone")
	}
	if input.Disabled != nil {
		if *input.Disabled {
			if user.DisabledAt == nil {
				now := time.Now().UTC()
				user.DisabledAt = &now
			}
		} else {
			user.DisabledAt = nil
		}
		changed = append(changed, "disabled")
	}

	if err := s.users.Update(ctx, user); err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "user.update", "user", user.ID.String(), map[string]any{
		"changed_fields": changed,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return user, nil
}

// DeleteUser permanently deletes a user account. Admin only; admins cannot delete themselves.
func (s *AuthService) DeleteUser(ctx context.Context, id uuid.UUID) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return fmt.Errorf("%w: admin role required to delete users", domain.ErrForbidden)
	}
	if id == uuid.Nil {
		return fmt.Errorf("%w: user id is required", domain.ErrInvalidInput)
	}
	if p.UserID == id {
		return fmt.Errorf("%w: cannot delete your own account", domain.ErrInvalidInput)
	}

	if err := s.users.Delete(ctx, id); err != nil {
		return err
	}

	if err := s.audit.Record(ctx, "user.delete", "user", id.String(), nil); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

// CreateAPIToken mints a new Scoped API Token for the authenticated principal.
// Non-admins cannot mint the "admin" scope, and only Analysts/Admins can mint "ingest:publish".
func (s *AuthService) CreateAPIToken(ctx context.Context, input CreateAPITokenInput) (*CreateAPITokenResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if p.IsAgent() && !p.IsAdmin() {
		return nil, fmt.Errorf("%w: non-admin agents cannot mint api tokens", domain.ErrForbidden)
	}

	validScopes, err := auth.ValidateScopes(input.Scopes)
	if err != nil {
		return nil, err
	}
	if slices.Contains(validScopes, domain.ScopeAdmin) && !p.IsAdmin() {
		return nil, fmt.Errorf("%w: admin role required to mint admin-scoped token", domain.ErrForbidden)
	}
	if slices.Contains(validScopes, domain.ScopeIngestPublish) && !p.IsAnalystOrAdmin() {
		return nil, fmt.Errorf("%w: analyst or admin role required to mint ingest:publish scope", domain.ErrForbidden)
	}

	if input.TeamID != nil {
		if _, err := s.teams.GetByID(ctx, *input.TeamID); err != nil {
			return nil, err
		}
		if !p.IsAdmin() {
			if _, err := s.teams.GetMembership(ctx, *input.TeamID, p.UserID); err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return nil, fmt.Errorf("%w: must belong to target team to mint team-scoped token", domain.ErrForbidden)
				}
				return nil, err
			}
		}
	}

	plaintext, token, err := s.tokenManager.CreateToken(
		ctx,
		p.UserID,
		input.TeamID,
		input.Name,
		validScopes,
		input.ExpiresAt,
	)
	if err != nil {
		return nil, err
	}

	meta := map[string]any{
		"name":         token.Name,
		"token_prefix": token.TokenPrefix,
		"scopes":       token.Scopes,
	}
	if token.TeamID != nil {
		meta["team_id"] = token.TeamID.String()
	}
	if err := s.audit.Record(ctx, "api_token.create", "api_token", token.ID.String(), meta); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return &CreateAPITokenResult{
		PlaintextToken: plaintext,
		Token:          token,
	}, nil
}

// ListAPITokens lists Scoped API Tokens. Admins may inspect any user's tokens; others only see their own.
func (s *AuthService) ListAPITokens(ctx context.Context, filter domain.APITokenFilter) ([]*domain.APIToken, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}

	if !p.IsAdmin() {
		if filter.UserID != nil && *filter.UserID != p.UserID {
			return nil, domain.PageResult{}, fmt.Errorf("%w: cannot list another user's api tokens", domain.ErrForbidden)
		}
		uid := p.UserID
		filter.UserID = &uid
	}

	list, total, err := s.tokens.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return list, domain.NewPageResult(filter.Page, total), nil
}

// RevokeAPIToken revokes a Scoped API Token. Admins may revoke any token; non-admin users may revoke their own.
func (s *AuthService) RevokeAPIToken(ctx context.Context, id uuid.UUID) (*domain.APIToken, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if id == uuid.Nil {
		return nil, fmt.Errorf("%w: token id is required", domain.ErrInvalidInput)
	}
	if p.IsAgent() && !p.IsAdmin() {
		return nil, fmt.Errorf("%w: non-admin agents cannot revoke api tokens", domain.ErrForbidden)
	}

	existing, err := s.tokens.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if !p.IsAdmin() && existing.UserID != p.UserID {
		return nil, fmt.Errorf("%w: cannot revoke another user's api token", domain.ErrForbidden)
	}

	revoked, err := s.tokens.Revoke(ctx, id, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "api_token.revoke", "api_token", revoked.ID.String(), map[string]any{
		"token_prefix":  revoked.TokenPrefix,
		"owner_user_id": revoked.UserID.String(),
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}
	return revoked, nil
}

// ListAuditLogs lists immutable audit log entries. Admin or Analyst only.
func (s *AuthService) ListAuditLogs(ctx context.Context, filter domain.AuditLogFilter) ([]*domain.AuditLog, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	if !p.IsAnalystOrAdmin() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: analyst or admin role required to view audit logs", domain.ErrForbidden)
	}

	logs, total, err := s.auditLogs.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return logs, domain.NewPageResult(filter.Page, total), nil
}
