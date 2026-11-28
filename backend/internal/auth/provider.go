package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	// AuthProviderLocal identifies SECRA's built-in username/email + bcrypt password provider.
	AuthProviderLocal = "local"
	// DefaultTeamSlug is the slug of the initial Team created during default admin bootstrap.
	DefaultTeamSlug = "default"
	// DefaultTeamName is the display name of the initial Team created during default admin bootstrap.
	DefaultTeamName = "Default Team"
)

// AuthProvider abstracts user credential verification so Phase 2 OIDC/SSO providers can be plugged in
// without altering AuthService or transport handlers.
type AuthProvider interface {
	Name() string
	Authenticate(ctx context.Context, usernameOrEmail, password string) (*domain.User, error)
}

// LocalAuthProvider authenticates users stored in PostgreSQL using bcrypt password verification.
type LocalAuthProvider struct {
	users domain.UserRepository
}

// NewLocalAuthProvider creates a LocalAuthProvider backed by UserRepository.
func NewLocalAuthProvider(users domain.UserRepository) *LocalAuthProvider {
	return &LocalAuthProvider{users: users}
}

// Name returns "local".
func (p *LocalAuthProvider) Name() string {
	return AuthProviderLocal
}

// Authenticate verifies usernameOrEmail and password against the local users table.
// Disabled accounts and non-local accounts are rejected with domain.ErrUnauthorized.
func (p *LocalAuthProvider) Authenticate(ctx context.Context, usernameOrEmail, password string) (*domain.User, error) {
	identifier := strings.TrimSpace(usernameOrEmail)
	if identifier == "" || password == "" {
		return nil, fmt.Errorf("%w: username and password are required", domain.ErrUnauthorized)
	}

	user, err := p.findUser(ctx, identifier)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("%w: invalid credentials", domain.ErrUnauthorized)
		}
		return nil, err
	}

	if user.DisabledAt != nil {
		return nil, fmt.Errorf("%w: user account is disabled", domain.ErrUnauthorized)
	}
	if user.AuthProvider != "" && user.AuthProvider != AuthProviderLocal {
		return nil, fmt.Errorf("%w: local password login is not enabled for this account", domain.ErrUnauthorized)
	}

	if err := VerifyPassword(password, user.PasswordHash); err != nil {
		return nil, fmt.Errorf("%w: invalid credentials", domain.ErrUnauthorized)
	}

	return user, nil
}

func (p *LocalAuthProvider) findUser(ctx context.Context, identifier string) (*domain.User, error) {
	if strings.Contains(identifier, "@") {
		user, err := p.users.GetByEmail(ctx, identifier)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	}
	return p.users.GetByUsername(ctx, identifier)
}

// BootstrapResult describes the outcome of BootstrapDefaultAdmin.
type BootstrapResult struct {
	Created bool
	Admin   *domain.User
	Team    *domain.Team
}

// BootstrapDefaultAdmin creates the initial Admin user and a default "default" Team (with the Admin as lead)
// ONLY when the users table is completely empty. Subsequent invocations are safe no-ops.
func BootstrapDefaultAdmin(
	ctx context.Context,
	userRepo domain.UserRepository,
	teamRepo domain.TeamRepository,
	username, password, email string,
) (*BootstrapResult, error) {
	count, err := userRepo.Count(ctx)
	if err != nil {
		return nil, fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return &BootstrapResult{Created: false}, nil
	}

	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	email = strings.TrimSpace(email)
	if email == "" {
		email = username + "@secra.local"
	}
	if password == "" {
		return nil, fmt.Errorf("%w: default admin password must not be empty", domain.ErrInvalidInput)
	}

	passwordHash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	admin := &domain.User{
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
		OrgRole:      domain.OrgRoleAdmin,
		AuthProvider: AuthProviderLocal,
		Locale:       "en",
		Timezone:     "UTC",
	}
	if err := userRepo.Create(ctx, admin); err != nil {
		return nil, fmt.Errorf("create default admin: %w", err)
	}

	var defaultTeam *domain.Team
	if teamRepo != nil {
		existing, err := teamRepo.GetBySlug(ctx, DefaultTeamSlug)
		if err == nil {
			defaultTeam = existing
		} else if errors.Is(err, domain.ErrNotFound) {
			defaultTeam = &domain.Team{
				Slug:        DefaultTeamSlug,
				Name:        DefaultTeamName,
				Description: "Default organization team created during initial bootstrap.",
			}
			if err := teamRepo.Create(ctx, defaultTeam); err != nil {
				return nil, fmt.Errorf("create default team: %w", err)
			}
		} else {
			return nil, fmt.Errorf("lookup default team: %w", err)
		}

		membership := &domain.TeamMembership{
			TeamID:   defaultTeam.ID,
			UserID:   admin.ID,
			TeamRole: domain.TeamRoleLead,
		}
		if err := teamRepo.AddMember(ctx, membership); err != nil && !errors.Is(err, domain.ErrConflict) {
			return nil, fmt.Errorf("add default admin to default team: %w", err)
		}
	}

	return &BootstrapResult{
		Created: true,
		Admin:   admin,
		Team:    defaultTeam,
	}, nil
}
