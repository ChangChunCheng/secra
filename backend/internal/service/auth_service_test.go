package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func startTestDB(t *testing.T) (*storage.Repositories, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_service_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start pgvector/pgvector:pg17 container")

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err, "get postgres connection string")

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err, "connect bun to test postgres")

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err, "run v2 migrations")

	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return storage.NewRepositories(wrapper.DB), cleanup
}

func userCtx(ctx context.Context, u *domain.User) context.Context {
	return auth.WithPrincipal(ctx, &auth.Principal{
		ActorType: domain.ActorTypeUser,
		UserID:    u.ID,
		Username:  u.Username,
		OrgRole:   u.OrgRole,
	})
}

func TestAuthServiceIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, cleanup := startTestDB(t)
	defer cleanup()

	// Bootstrap default admin and default team.
	boot, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "admin-pass-123", "admin@secra.local")
	require.NoError(t, err)
	require.True(t, boot.Created)

	provider := auth.NewLocalAuthProvider(repos.Users)
	jwtMgr, err := auth.NewJWTManager("test-jwt-secret", 2*time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authSvc := service.NewAuthService(provider, jwtMgr, tokenMgr, repos.Users, repos.Teams, repos.APITokens, repos.AuditLogs)

	// 1. Login by username & email + GetMe.
	loginRes, err := authSvc.Login(ctx, "admin", "admin-pass-123")
	require.NoError(t, err)
	assert.NotEmpty(t, loginRes.AccessToken)
	assert.Equal(t, boot.Admin.ID, loginRes.User.ID)

	_, err = authSvc.Login(ctx, "admin@secra.local", "admin-pass-123")
	require.NoError(t, err)

	_, err = authSvc.Login(ctx, "admin", "wrong-pass")
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	adminCtx := userCtx(ctx, boot.Admin)
	me, myTeams, err := authSvc.GetMe(adminCtx)
	require.NoError(t, err)
	assert.Equal(t, "admin", me.Username)
	require.Len(t, myTeams, 1)
	assert.Equal(t, auth.DefaultTeamSlug, myTeams[0].TeamSlug)
	assert.Equal(t, domain.TeamRoleLead, myTeams[0].TeamRole)

	// 2. Create analyst and member users (admin only).
	analyst, err := authSvc.CreateUser(adminCtx, service.CreateUserInput{
		Username: "analyst1",
		Email:    "analyst1@secra.local",
		Password: "analyst-password",
		OrgRole:  domain.OrgRoleAnalyst,
		Locale:   "zh-TW",
		Timezone: "Asia/Taipei",
	})
	require.NoError(t, err)
	assert.Equal(t, domain.OrgRoleAnalyst, analyst.OrgRole)

	member, err := authSvc.CreateUser(adminCtx, service.CreateUserInput{
		Username: "member1",
		Email:    "member1@secra.local",
		Password: "member-password",
		OrgRole:  domain.OrgRoleMember,
	})
	require.NoError(t, err)
	assert.Equal(t, domain.OrgRoleMember, member.OrgRole)

	// Duplicate username conflicts.
	_, err = authSvc.CreateUser(adminCtx, service.CreateUserInput{
		Username: "member1",
		Email:    "other@secra.local",
		Password: "password",
		OrgRole:  domain.OrgRoleMember,
	})
	assert.ErrorIs(t, err, domain.ErrConflict)

	analystCtx := userCtx(ctx, analyst)
	memberCtx := userCtx(ctx, member)

	// Non-admin cannot create users.
	_, err = authSvc.CreateUser(analystCtx, service.CreateUserInput{
		Username: "nope", Email: "nope@secra.local", Password: "pw", OrgRole: domain.OrgRoleMember,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)
	_, err = authSvc.CreateUser(memberCtx, service.CreateUserInput{
		Username: "nope2", Email: "nope2@secra.local", Password: "pw", OrgRole: domain.OrgRoleMember,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 3. ListUsers: admin & analyst allowed, member forbidden.
	users, page, err := authSvc.ListUsers(analystCtx, domain.UserFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(3), page.TotalCount)
	assert.Len(t, users, 3)

	_, _, err = authSvc.ListUsers(memberCtx, domain.UserFilter{})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 4. UpdateUser RBAC: member can update own locale/timezone/password, not org_role/email/disabled or others.
	newLocale := "ja"
	newTZ := "Asia/Tokyo"
	newPass := "member-new-pass"
	updatedMember, err := authSvc.UpdateUser(memberCtx, service.UpdateUserInput{
		ID:       member.ID,
		Locale:   &newLocale,
		Timezone: &newTZ,
		Password: &newPass,
	})
	require.NoError(t, err)
	assert.Equal(t, "ja", updatedMember.Locale)
	assert.Equal(t, "Asia/Tokyo", updatedMember.Timezone)

	// Verify updated password works.
	_, err = authSvc.Login(ctx, "member1", "member-new-pass")
	require.NoError(t, err)

	// Member cannot escalate own role or edit another user.
	adminRole := domain.OrgRoleAdmin
	_, err = authSvc.UpdateUser(memberCtx, service.UpdateUserInput{
		ID:      member.ID,
		OrgRole: &adminRole,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = authSvc.UpdateUser(memberCtx, service.UpdateUserInput{
		ID:     analyst.ID,
		Locale: &newLocale,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 5. Scoped API Token RBAC & lifecycle.
	// Member cannot mint admin or ingest:publish scopes.
	_, err = authSvc.CreateAPIToken(memberCtx, service.CreateAPITokenInput{
		Name:   "escalate-admin",
		Scopes: []string{domain.ScopeAdmin},
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = authSvc.CreateAPIToken(memberCtx, service.CreateAPITokenInput{
		Name:   "escalate-publish",
		Scopes: []string{domain.ScopeIngestPublish},
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Member cannot mint token bound to a team they do not belong to.
	_, err = authSvc.CreateAPIToken(memberCtx, service.CreateAPITokenInput{
		Name:   "wrong-team",
		TeamID: &boot.Team.ID,
		Scopes: []string{domain.ScopeIntelRead},
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Member CAN mint intel:read + ingest:submit token.
	memberTokenRes, err := authSvc.CreateAPIToken(memberCtx, service.CreateAPITokenInput{
		Name:   "member-bot",
		Scopes: []string{domain.ScopeIntelRead, domain.ScopeIngestSubmit},
	})
	require.NoError(t, err)
	assert.True(t, auth.IsAPIToken(memberTokenRes.PlaintextToken))

	// Analyst CAN mint ingest:publish, CANNOT mint admin.
	_, err = authSvc.CreateAPIToken(analystCtx, service.CreateAPITokenInput{
		Name:   "analyst-publish-bot",
		Scopes: []string{domain.ScopeIngestPublish, domain.ScopeIntelRead},
	})
	require.NoError(t, err)

	_, err = authSvc.CreateAPIToken(analystCtx, service.CreateAPITokenInput{
		Name:   "analyst-admin-nope",
		Scopes: []string{domain.ScopeAdmin},
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Admin CAN mint admin-scoped token and use it as an Agent to create another user!
	adminTokenRes, err := authSvc.CreateAPIToken(adminCtx, service.CreateAPITokenInput{
		Name:   "admin-automation",
		TeamID: &boot.Team.ID,
		Scopes: []string{domain.ScopeAdmin},
	})
	require.NoError(t, err)

	agentPrincipal, err := tokenMgr.AuthenticateToken(ctx, adminTokenRes.PlaintextToken)
	require.NoError(t, err)
	assert.Equal(t, domain.ActorTypeAgent, agentPrincipal.ActorType)
	assert.True(t, agentPrincipal.IsAdmin())

	tempUser, err := authSvc.CreateUser(auth.WithPrincipal(ctx, agentPrincipal), service.CreateUserInput{
		Username: "tempuser",
		Email:    "temp@secra.local",
		Password: "temp-password",
		OrgRole:  domain.OrgRoleMember,
	})
	require.NoError(t, err)

	// ListAPITokens: member only sees own tokens, forbidden from querying admin's tokens.
	ownTokens, _, err := authSvc.ListAPITokens(memberCtx, domain.APITokenFilter{})
	require.NoError(t, err)
	require.Len(t, ownTokens, 1)
	assert.Equal(t, memberTokenRes.Token.ID, ownTokens[0].ID)

	_, _, err = authSvc.ListAPITokens(memberCtx, domain.APITokenFilter{UserID: &boot.Admin.ID})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// RevokeAPIToken: member cannot revoke admin's token, CAN revoke own; revoked token fails auth.
	_, err = authSvc.RevokeAPIToken(memberCtx, adminTokenRes.Token.ID)
	assert.ErrorIs(t, err, domain.ErrForbidden)

	revoked, err := authSvc.RevokeAPIToken(memberCtx, memberTokenRes.Token.ID)
	require.NoError(t, err)
	assert.NotNil(t, revoked.RevokedAt)

	_, err = tokenMgr.AuthenticateToken(ctx, memberTokenRes.PlaintextToken)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// 6. DeleteUser: admin cannot self-delete; can delete tempUser; non-admin forbidden.
	err = authSvc.DeleteUser(adminCtx, boot.Admin.ID)
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	err = authSvc.DeleteUser(analystCtx, tempUser.ID)
	assert.ErrorIs(t, err, domain.ErrForbidden)

	require.NoError(t, authSvc.DeleteUser(adminCtx, tempUser.ID))

	// 7. AuditLogs verification & RBAC.
	_, _, err = authSvc.ListAuditLogs(memberCtx, domain.AuditLogFilter{})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	logs, logPage, err := authSvc.ListAuditLogs(analystCtx, domain.AuditLogFilter{
		Page: domain.PageRequest{Page: 1, PageSize: 50},
	})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, logPage.TotalCount, int64(8))

	// Confirm the agent-created user audit row recorded ActorType="agent" and the exact TokenID.
	var foundAgentCreate bool
	for _, entry := range logs {
		if entry.Action == "user.create" && entry.ResourceID == tempUser.ID.String() {
			foundAgentCreate = true
			assert.Equal(t, domain.ActorTypeAgent, entry.ActorType)
			require.NotNil(t, entry.ActorID)
			assert.Equal(t, boot.Admin.ID, *entry.ActorID)
			require.NotNil(t, entry.TokenID)
			assert.Equal(t, adminTokenRes.Token.ID, *entry.TokenID)
		}
	}
	assert.True(t, foundAgentCreate, "expected agent-attributed user.create audit log")
}
