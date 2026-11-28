package user_test

import (
	"bytes"
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/cmd/cli/user"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/storage"
)

// --- Minimal in-memory repositories for fast CLI command tests ---

type fakeUsers struct {
	items map[uuid.UUID]*domain.User
}

func (f *fakeUsers) Create(_ context.Context, u *domain.User) error {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	cp := *u
	f.items[cp.ID] = &cp
	return nil
}
func (f *fakeUsers) GetByID(_ context.Context, id uuid.UUID) (*domain.User, error) {
	u, ok := f.items[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *u
	return &cp, nil
}
func (f *fakeUsers) GetByUsername(_ context.Context, username string) (*domain.User, error) {
	for _, u := range f.items {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (f *fakeUsers) GetByEmail(_ context.Context, email string) (*domain.User, error) {
	for _, u := range f.items {
		if u.Email == email {
			cp := *u
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (f *fakeUsers) List(_ context.Context, _ domain.UserFilter) ([]*domain.User, int64, error) {
	out := make([]*domain.User, 0, len(f.items))
	for _, u := range f.items {
		cp := *u
		out = append(out, &cp)
	}
	return out, int64(len(out)), nil
}
func (f *fakeUsers) Update(_ context.Context, u *domain.User) error {
	if _, ok := f.items[u.ID]; !ok {
		return domain.ErrNotFound
	}
	cp := *u
	f.items[cp.ID] = &cp
	return nil
}
func (f *fakeUsers) Delete(_ context.Context, id uuid.UUID) error {
	delete(f.items, id)
	return nil
}
func (f *fakeUsers) Count(_ context.Context) (int64, error) { return int64(len(f.items)), nil }

type fakeTeams struct {
	items map[uuid.UUID]*domain.Team
}

func (f *fakeTeams) Create(_ context.Context, t *domain.Team) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	cp := *t
	f.items[cp.ID] = &cp
	return nil
}
func (f *fakeTeams) GetByID(_ context.Context, id uuid.UUID) (*domain.Team, error) {
	t, ok := f.items[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *t
	return &cp, nil
}
func (f *fakeTeams) GetBySlug(_ context.Context, slug string) (*domain.Team, error) {
	for _, t := range f.items {
		if t.Slug == slug {
			cp := *t
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (f *fakeTeams) GetByIDOrSlug(ctx context.Context, idOrSlug string) (*domain.Team, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		return f.GetByID(ctx, id)
	}
	return f.GetBySlug(ctx, idOrSlug)
}
func (f *fakeTeams) List(_ context.Context, _ domain.TeamFilter) ([]*domain.Team, int64, error) {
	return nil, 0, nil
}
func (f *fakeTeams) Update(_ context.Context, _ *domain.Team) error          { return nil }
func (f *fakeTeams) Delete(_ context.Context, _ uuid.UUID) error             { return nil }
func (f *fakeTeams) AddMember(_ context.Context, _ *domain.TeamMembership) error { return nil }
func (f *fakeTeams) UpdateMemberRole(_ context.Context, _, _ uuid.UUID, _ domain.TeamRole) error {
	return nil
}
func (f *fakeTeams) RemoveMember(_ context.Context, _, _ uuid.UUID) error { return nil }
func (f *fakeTeams) GetMembership(_ context.Context, _, _ uuid.UUID) (*domain.TeamMembership, error) {
	return nil, domain.ErrNotFound
}
func (f *fakeTeams) ListMembers(_ context.Context, _ uuid.UUID, _ domain.PageRequest) ([]*domain.TeamMemberView, int64, error) {
	return nil, 0, nil
}
func (f *fakeTeams) ListUserTeams(_ context.Context, _ uuid.UUID) ([]*domain.UserTeamSummary, error) {
	return nil, nil
}

type fakeTokens struct {
	items map[uuid.UUID]*domain.APIToken
}

func (f *fakeTokens) Create(_ context.Context, t *domain.APIToken) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	cp := *t
	f.items[cp.ID] = &cp
	return nil
}
func (f *fakeTokens) GetByID(_ context.Context, id uuid.UUID) (*domain.APIToken, error) {
	t, ok := f.items[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *t
	return &cp, nil
}
func (f *fakeTokens) GetByHash(_ context.Context, hash string) (*domain.APIToken, error) {
	for _, t := range f.items {
		if t.TokenHash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (f *fakeTokens) List(_ context.Context, _ domain.APITokenFilter) ([]*domain.APIToken, int64, error) {
	out := make([]*domain.APIToken, 0, len(f.items))
	for _, t := range f.items {
		cp := *t
		out = append(out, &cp)
	}
	return out, int64(len(out)), nil
}
func (f *fakeTokens) UpdateLastUsed(_ context.Context, _ uuid.UUID, _ time.Time) error { return nil }
func (f *fakeTokens) Revoke(_ context.Context, id uuid.UUID, revokedAt time.Time) (*domain.APIToken, error) {
	t, ok := f.items[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	ts := revokedAt.UTC()
	t.RevokedAt = &ts
	cp := *t
	return &cp, nil
}

type fakeAudits struct {
	entries []*domain.AuditLog
}

func (f *fakeAudits) Create(_ context.Context, e *domain.AuditLog) error {
	cp := *e
	f.entries = append(f.entries, &cp)
	return nil
}
func (f *fakeAudits) List(_ context.Context, _ domain.AuditLogFilter) ([]*domain.AuditLog, int64, error) {
	return f.entries, int64(len(f.entries)), nil
}

func TestUserAndTokenCLICommands(t *testing.T) {
	// Default constructors expose expected subcommands.
	assert.Equal(t, "user", user.NewUserCommand().Use)
	assert.Equal(t, "token", user.NewTokenCommand().Use)

	uRepo := &fakeUsers{items: make(map[uuid.UUID]*domain.User)}
	tRepo := &fakeTeams{items: make(map[uuid.UUID]*domain.Team)}
	tokRepo := &fakeTokens{items: make(map[uuid.UUID]*domain.APIToken)}
	audRepo := &fakeAudits{}

	factory := func(_ context.Context) (*storage.Repositories, func(), error) {
		return &storage.Repositories{
			Users:     uRepo,
			Teams:     tRepo,
			APITokens: tokRepo,
			AuditLogs: audRepo,
		}, func() {}, nil
	}

	// 1. user bootstrap-admin
	var out bytes.Buffer
	cmd := user.NewUserCommandWithFactory(factory)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"bootstrap-admin", "--username", "admin", "--password", "admin-init", "--email", "admin@secra.local"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "Bootstrapped default admin admin")

	// 2. user create
	out.Reset()
	cmd = user.NewUserCommandWithFactory(factory)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"create", "--username", "analyst", "--email", "analyst@secra.local", "--password", "initial-pw", "--role", "analyst"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "Created user analyst")

	// 3. user list
	out.Reset()
	cmd = user.NewUserCommandWithFactory(factory)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"list"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "admin")
	assert.Contains(t, out.String(), "analyst")
	assert.Contains(t, out.String(), "Total: 2")

	// 4. user reset-password
	out.Reset()
	cmd = user.NewUserCommandWithFactory(factory)
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"reset-password", "--username", "analyst", "--password", "rotated-pw"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "Password reset for user analyst")

	analystUser, err := uRepo.GetByUsername(context.Background(), "analyst")
	require.NoError(t, err)
	require.NoError(t, auth.VerifyPassword("rotated-pw", analystUser.PasswordHash))

	// 5. token create
	out.Reset()
	tCmd := user.NewTokenCommandWithFactory(factory)
	tCmd.SetOut(&out)
	tCmd.SetArgs([]string{"create", "--user", "analyst", "--name", "mcp-agent", "--team", "default", "--scopes", "intel:read,ingest:publish", "--expires-in", "24h"})
	require.NoError(t, tCmd.Execute())
	assert.Regexp(t, regexp.MustCompile(`secra_[0-9a-f]{8}_[0-9a-f]{48}`), out.String())

	// 6. token list
	out.Reset()
	tCmd = user.NewTokenCommandWithFactory(factory)
	tCmd.SetOut(&out)
	tCmd.SetArgs([]string{"list", "--user", "analyst"})
	require.NoError(t, tCmd.Execute())
	assert.Contains(t, out.String(), "mcp-agent")
	assert.Contains(t, out.String(), "Total: 1")

	// 7. token revoke
	var createdTokenID uuid.UUID
	for id := range tokRepo.items {
		createdTokenID = id
	}
	require.NotEqual(t, uuid.Nil, createdTokenID)

	out.Reset()
	tCmd = user.NewTokenCommandWithFactory(factory)
	tCmd.SetOut(&out)
	tCmd.SetArgs([]string{"revoke", "--id", createdTokenID.String()})
	require.NoError(t, tCmd.Execute())
	assert.Contains(t, out.String(), "Revoked Scoped API Token mcp-agent")
	assert.NotNil(t, tokRepo.items[createdTokenID].RevokedAt)

	// Audit logs recorded for CLI mutations.
	assert.GreaterOrEqual(t, len(audRepo.entries), 5)
}
