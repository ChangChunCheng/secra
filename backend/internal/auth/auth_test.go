package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// --- In-memory test doubles for fast deterministic unit tests ---

type memUserRepo struct {
	users map[uuid.UUID]*domain.User
}

func newMemUserRepo() *memUserRepo {
	return &memUserRepo{users: make(map[uuid.UUID]*domain.User)}
}

func (r *memUserRepo) Create(_ context.Context, user *domain.User) error {
	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	for _, existing := range r.users {
		if existing.Username == user.Username || existing.Email == user.Email {
			return domain.ErrConflict
		}
	}
	cp := *user
	r.users[cp.ID] = &cp
	return nil
}

func (r *memUserRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.User, error) {
	u, ok := r.users[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (r *memUserRepo) GetByUsername(_ context.Context, username string) (*domain.User, error) {
	for _, u := range r.users {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memUserRepo) GetByEmail(_ context.Context, email string) (*domain.User, error) {
	for _, u := range r.users {
		if u.Email == email {
			cp := *u
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memUserRepo) List(_ context.Context, _ domain.UserFilter) ([]*domain.User, int64, error) {
	out := make([]*domain.User, 0, len(r.users))
	for _, u := range r.users {
		cp := *u
		out = append(out, &cp)
	}
	return out, int64(len(out)), nil
}

func (r *memUserRepo) Update(_ context.Context, user *domain.User) error {
	if _, ok := r.users[user.ID]; !ok {
		return domain.ErrNotFound
	}
	cp := *user
	r.users[cp.ID] = &cp
	return nil
}

func (r *memUserRepo) Delete(_ context.Context, id uuid.UUID) error {
	if _, ok := r.users[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.users, id)
	return nil
}

func (r *memUserRepo) Count(_ context.Context) (int64, error) {
	return int64(len(r.users)), nil
}

type memTeamRepo struct {
	teams       map[uuid.UUID]*domain.Team
	memberships map[string]*domain.TeamMembership
}

func newMemTeamRepo() *memTeamRepo {
	return &memTeamRepo{
		teams:       make(map[uuid.UUID]*domain.Team),
		memberships: make(map[string]*domain.TeamMembership),
	}
}

func (r *memTeamRepo) Create(_ context.Context, team *domain.Team) error {
	if team.ID == uuid.Nil {
		team.ID = uuid.New()
	}
	for _, existing := range r.teams {
		if existing.Slug == team.Slug {
			return domain.ErrConflict
		}
	}
	cp := *team
	r.teams[cp.ID] = &cp
	return nil
}

func (r *memTeamRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.Team, error) {
	t, ok := r.teams[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (r *memTeamRepo) GetBySlug(_ context.Context, slug string) (*domain.Team, error) {
	for _, t := range r.teams {
		if t.Slug == slug {
			cp := *t
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memTeamRepo) GetByIDOrSlug(ctx context.Context, idOrSlug string) (*domain.Team, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		return r.GetByID(ctx, id)
	}
	return r.GetBySlug(ctx, idOrSlug)
}

func (r *memTeamRepo) List(_ context.Context, _ domain.TeamFilter) ([]*domain.Team, int64, error) {
	return nil, 0, nil
}
func (r *memTeamRepo) Update(_ context.Context, _ *domain.Team) error { return nil }
func (r *memTeamRepo) Delete(_ context.Context, _ uuid.UUID) error    { return nil }

func (r *memTeamRepo) AddMember(_ context.Context, m *domain.TeamMembership) error {
	key := m.TeamID.String() + ":" + m.UserID.String()
	if _, exists := r.memberships[key]; exists {
		return domain.ErrConflict
	}
	cp := *m
	r.memberships[key] = &cp
	return nil
}

func (r *memTeamRepo) UpdateMemberRole(_ context.Context, _, _ uuid.UUID, _ domain.TeamRole) error {
	return nil
}
func (r *memTeamRepo) RemoveMember(_ context.Context, _, _ uuid.UUID) error { return nil }
func (r *memTeamRepo) GetMembership(_ context.Context, teamID, userID uuid.UUID) (*domain.TeamMembership, error) {
	key := teamID.String() + ":" + userID.String()
	m, ok := r.memberships[key]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *m
	return &cp, nil
}
func (r *memTeamRepo) ListMembers(_ context.Context, _ uuid.UUID, _ domain.PageRequest) ([]*domain.TeamMemberView, int64, error) {
	return nil, 0, nil
}
func (r *memTeamRepo) ListUserTeams(_ context.Context, _ uuid.UUID) ([]*domain.UserTeamSummary, error) {
	return nil, nil
}

type memTokenRepo struct {
	tokens map[uuid.UUID]*domain.APIToken
}

func newMemTokenRepo() *memTokenRepo {
	return &memTokenRepo{tokens: make(map[uuid.UUID]*domain.APIToken)}
}

func (r *memTokenRepo) Create(_ context.Context, token *domain.APIToken) error {
	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	cp := *token
	r.tokens[cp.ID] = &cp
	return nil
}

func (r *memTokenRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.APIToken, error) {
	t, ok := r.tokens[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (r *memTokenRepo) GetByHash(_ context.Context, tokenHash string) (*domain.APIToken, error) {
	for _, t := range r.tokens {
		if t.TokenHash == tokenHash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *memTokenRepo) List(_ context.Context, _ domain.APITokenFilter) ([]*domain.APIToken, int64, error) {
	return nil, 0, nil
}

func (r *memTokenRepo) UpdateLastUsed(_ context.Context, id uuid.UUID, usedAt time.Time) error {
	t, ok := r.tokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	ts := usedAt.UTC()
	t.LastUsedAt = &ts
	return nil
}

func (r *memTokenRepo) Revoke(_ context.Context, id uuid.UUID, revokedAt time.Time) (*domain.APIToken, error) {
	t, ok := r.tokens[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	ts := revokedAt.UTC()
	t.RevokedAt = &ts
	cp := *t
	return &cp, nil
}

type memAuditRepo struct {
	entries []*domain.AuditLog
}

func (r *memAuditRepo) Create(_ context.Context, entry *domain.AuditLog) error {
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	cp := *entry
	r.entries = append(r.entries, &cp)
	return nil
}

func (r *memAuditRepo) List(_ context.Context, _ domain.AuditLogFilter) ([]*domain.AuditLog, int64, error) {
	return r.entries, int64(len(r.entries)), nil
}

// --- Unit Tests ---

func TestPasswordHashing(t *testing.T) {
	hash, err := auth.HashPassword("s3cr3t-pass!")
	require.NoError(t, err)
	assert.NotEqual(t, "s3cr3t-pass!", hash)

	require.NoError(t, auth.VerifyPassword("s3cr3t-pass!", hash))
	require.NoError(t, auth.CheckPasswordHash("s3cr3t-pass!", hash))

	err = auth.VerifyPassword("wrong-pass", hash)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	_, err = auth.HashPassword("")
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	err = auth.VerifyPassword("", hash)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)
}

func TestJWTIssueVerifyAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	mgr, err := auth.NewJWTManager("super-secret-signing-key", time.Hour)
	require.NoError(t, err)
	mgr.WithClock(func() time.Time { return now })

	user := &domain.User{
		ID:       uuid.New(),
		Username: "alice",
		Email:    "alice@secra.local",
		OrgRole:  domain.OrgRoleAnalyst,
	}

	token, exp, err := mgr.Issue(user)
	require.NoError(t, err)
	assert.Equal(t, now.Add(time.Hour), exp)

	claims, err := mgr.Verify(token)
	require.NoError(t, err)
	assert.Equal(t, user.ID, claims.UserID)
	assert.Equal(t, "alice", claims.Username)
	assert.Equal(t, domain.OrgRoleAnalyst, claims.OrgRole)

	// Tampered signature must fail.
	_, err = mgr.Verify(token + "x")
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Different signing key must fail.
	otherMgr, err := auth.NewJWTManager("different-secret-key", time.Hour)
	require.NoError(t, err)
	otherMgr.WithClock(func() time.Time { return now })
	_, err = otherMgr.Verify(token)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Expired token must fail.
	mgr.WithClock(func() time.Time { return now.Add(time.Hour + time.Second) })
	_, err = mgr.Verify(token)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Disabled user cannot be issued a JWT.
	disabledAt := now
	user.DisabledAt = &disabledAt
	_, _, err = mgr.Issue(user)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Empty secret rejected.
	_, err = auth.NewJWTManager("", time.Hour)
	assert.ErrorIs(t, err, domain.ErrInvalidInput)
}

func TestScopedAPITokenLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

	userRepo := newMemUserRepo()
	tokenRepo := newMemTokenRepo()
	u := &domain.User{
		ID:       uuid.New(),
		Username: "secops",
		Email:    "secops@secra.local",
		OrgRole:  domain.OrgRoleAdmin,
	}
	require.NoError(t, userRepo.Create(ctx, u))

	tokenMgr := auth.NewTokenManager(tokenRepo, userRepo).WithClock(func() time.Time { return now })

	// Format & scope validation.
	_, _, err := tokenMgr.CreateToken(ctx, u.ID, nil, "bad-scope", []string{"invalid:scope"}, nil)
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	_, _, err = tokenMgr.CreateToken(ctx, u.ID, nil, "no-scopes", nil, nil)
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	past := now.Add(-time.Minute)
	_, _, err = tokenMgr.CreateToken(ctx, u.ID, nil, "past-exp", []string{domain.ScopeIntelRead}, &past)
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	// Create valid expiring token with duplicate scope deduplication.
	exp := now.Add(2 * time.Hour)
	teamID := uuid.New()
	plaintext, record, err := tokenMgr.CreateToken(
		ctx,
		u.ID,
		&teamID,
		"soc-agent",
		[]string{domain.ScopeIntelRead, domain.ScopeIngestSubmit, domain.ScopeIntelRead},
		&exp,
	)
	require.NoError(t, err)
	assert.Regexp(t, regexp.MustCompile(`^secra_[0-9a-f]{8}_[0-9a-f]{48}$`), plaintext)
	assert.True(t, auth.IsAPIToken(plaintext))
	assert.Equal(t, plaintext[:14], record.TokenPrefix)
	assert.Equal(t, auth.HashToken(plaintext), record.TokenHash)
	assert.NotEqual(t, plaintext, record.TokenHash)
	assert.Equal(t, []string{domain.ScopeIntelRead, domain.ScopeIngestSubmit}, record.Scopes)

	// Authenticate valid token.
	principal, err := tokenMgr.AuthenticateToken(ctx, plaintext)
	require.NoError(t, err)
	assert.Equal(t, domain.ActorTypeAgent, principal.ActorType)
	assert.Equal(t, u.ID, principal.UserID)
	assert.Equal(t, &record.ID, principal.TokenID)
	assert.Equal(t, &teamID, principal.TeamID)
	assert.True(t, principal.HasScope(domain.ScopeIntelRead))
	assert.True(t, principal.HasScope(domain.ScopeIngestSubmit))
	assert.False(t, principal.IsAdmin(), "agent token without admin scope must NOT inherit owner admin role")
	assert.False(t, principal.CanPublishAdvisory())
	assert.True(t, principal.CanSubmitAdvisory())

	// Verify LastUsedAt was updated.
	stored, err := tokenRepo.GetByID(ctx, record.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.LastUsedAt)
	assert.Equal(t, now, *stored.LastUsedAt)

	// Expired token is rejected.
	tokenMgr.WithClock(func() time.Time { return exp.Add(time.Second) })
	_, err = tokenMgr.AuthenticateToken(ctx, plaintext)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Reset clock; revoke token -> rejected.
	tokenMgr.WithClock(func() time.Time { return now.Add(time.Minute) })
	_, err = tokenRepo.Revoke(ctx, record.ID, now.Add(time.Minute))
	require.NoError(t, err)
	_, err = tokenMgr.AuthenticateToken(ctx, plaintext)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Active token owned by disabled user -> rejected.
	plaintext2, _, err := tokenMgr.CreateToken(ctx, u.ID, nil, "agent-2", []string{domain.ScopeIntelRead}, nil)
	require.NoError(t, err)
	disabledAt := now
	u.DisabledAt = &disabledAt
	require.NoError(t, userRepo.Update(ctx, u))
	_, err = tokenMgr.AuthenticateToken(ctx, plaintext2)
	assert.ErrorIs(t, err, domain.ErrUnauthorized)
}

func TestPrincipalRBACMatrix(t *testing.T) {
	adminUser := &auth.Principal{ActorType: domain.ActorTypeUser, OrgRole: domain.OrgRoleAdmin}
	analystUser := &auth.Principal{ActorType: domain.ActorTypeUser, OrgRole: domain.OrgRoleAnalyst}
	memberUser := &auth.Principal{ActorType: domain.ActorTypeUser, OrgRole: domain.OrgRoleMember}

	assert.True(t, adminUser.IsAdmin())
	assert.True(t, adminUser.IsAnalystOrAdmin())
	assert.True(t, adminUser.CanPublishAdvisory())

	assert.False(t, analystUser.IsAdmin())
	assert.True(t, analystUser.IsAnalystOrAdmin())
	assert.True(t, analystUser.CanPublishAdvisory())

	assert.False(t, memberUser.IsAdmin())
	assert.False(t, memberUser.IsAnalystOrAdmin())
	assert.False(t, memberUser.CanPublishAdvisory())
	assert.True(t, memberUser.CanSubmitAdvisory())

	agentReadOnly := &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		OrgRole:   domain.OrgRoleAdmin,
		Scopes:    []string{domain.ScopeIntelRead},
	}
	assert.False(t, agentReadOnly.IsAdmin())
	assert.False(t, agentReadOnly.IsAnalystOrAdmin())
	assert.False(t, agentReadOnly.CanPublishAdvisory())
	assert.False(t, agentReadOnly.CanSubmitAdvisory())
	assert.True(t, agentReadOnly.CanReadIntel())
	assert.False(t, agentReadOnly.CanWriteTriage())

	agentPublisher := &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		OrgRole:   domain.OrgRoleAnalyst,
		Scopes:    []string{domain.ScopeIngestPublish, domain.ScopeTriageWrite},
	}
	assert.False(t, agentPublisher.IsAdmin())
	assert.True(t, agentPublisher.CanPublishAdvisory())
	assert.True(t, agentPublisher.CanSubmitAdvisory())
	assert.True(t, agentPublisher.CanWriteTriage())

	agentAdmin := &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		OrgRole:   domain.OrgRoleAdmin,
		Scopes:    []string{domain.ScopeAdmin},
	}
	assert.True(t, agentAdmin.IsAdmin())
	assert.True(t, agentAdmin.IsAnalystOrAdmin())
	assert.True(t, agentAdmin.CanPublishAdvisory())
	assert.True(t, agentAdmin.CanReadIntel())
	assert.True(t, agentAdmin.CanWriteAssets())
}

func TestLocalAuthProviderAndBootstrap(t *testing.T) {
	ctx := context.Background()
	userRepo := newMemUserRepo()
	teamRepo := newMemTeamRepo()

	// Bootstrap on empty DB creates admin + default team with lead role.
	res, err := auth.BootstrapDefaultAdmin(ctx, userRepo, teamRepo, "admin", "init-password", "")
	require.NoError(t, err)
	assert.True(t, res.Created)
	require.NotNil(t, res.Admin)
	require.NotNil(t, res.Team)
	assert.Equal(t, "admin", res.Admin.Username)
	assert.Equal(t, "admin@secra.local", res.Admin.Email)
	assert.Equal(t, domain.OrgRoleAdmin, res.Admin.OrgRole)
	assert.Equal(t, auth.DefaultTeamSlug, res.Team.Slug)

	membership, err := teamRepo.GetMembership(ctx, res.Team.ID, res.Admin.ID)
	require.NoError(t, err)
	assert.Equal(t, domain.TeamRoleLead, membership.TeamRole)

	// Second bootstrap is a safe no-op.
	res2, err := auth.BootstrapDefaultAdmin(ctx, userRepo, teamRepo, "other", "other-pass", "other@secra.local")
	require.NoError(t, err)
	assert.False(t, res2.Created)

	// LocalAuthProvider authenticates by username and email.
	provider := auth.NewLocalAuthProvider(userRepo)
	assert.Equal(t, "local", provider.Name())

	authed, err := provider.Authenticate(ctx, "admin", "init-password")
	require.NoError(t, err)
	assert.Equal(t, res.Admin.ID, authed.ID)

	authedByEmail, err := provider.Authenticate(ctx, "admin@secra.local", "init-password")
	require.NoError(t, err)
	assert.Equal(t, res.Admin.ID, authedByEmail.ID)

	_, err = provider.Authenticate(ctx, "admin", "wrong-password")
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	// Non-local OIDC user rejected by LocalAuthProvider.
	oidcUser := &domain.User{
		Username:     "sso-user",
		Email:        "sso@secra.local",
		AuthProvider: "oidc",
		OrgRole:      domain.OrgRoleMember,
	}
	require.NoError(t, userRepo.Create(ctx, oidcUser))
	_, err = provider.Authenticate(ctx, "sso-user", "anything")
	assert.ErrorIs(t, err, domain.ErrUnauthorized)
}

func TestGRPCInterceptorAndHTTPMiddleware(t *testing.T) {
	ctx := context.Background()
	userRepo := newMemUserRepo()
	tokenRepo := newMemTokenRepo()

	hash, err := auth.HashPassword("password123")
	require.NoError(t, err)
	u := &domain.User{
		ID:           uuid.New(),
		Username:     "bob",
		Email:        "bob@secra.local",
		PasswordHash: hash,
		OrgRole:      domain.OrgRoleAnalyst,
		AuthProvider: auth.AuthProviderLocal,
	}
	require.NoError(t, userRepo.Create(ctx, u))

	jwtMgr, err := auth.NewJWTManager("interceptor-secret", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(tokenRepo, userRepo)

	jwtStr, _, err := jwtMgr.Issue(u)
	require.NoError(t, err)

	apiTokenStr, apiTokenRec, err := tokenMgr.CreateToken(ctx, u.ID, nil, "mcp-bot", []string{domain.ScopeIntelRead}, nil)
	require.NoError(t, err)

	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, userRepo)
	interceptor := authenticator.UnaryServerInterceptor()

	// 1. Public gRPC endpoint passes without auth.
	resp, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: secrav2.AuthService_Login_FullMethodName}, func(ctx context.Context, _ any) (any, error) {
		_, ok := auth.PrincipalFromContext(ctx)
		assert.False(t, ok)
		return "ok", nil
	})
	require.NoError(t, err)
	assert.Equal(t, "ok", resp)

	// 2. Protected gRPC endpoint rejects missing auth with codes.Unauthenticated.
	_, err = interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: secrav2.AuthService_GetMe_FullMethodName}, func(_ context.Context, _ any) (any, error) {
		return "unreachable", nil
	})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	// 3. Protected gRPC endpoint accepts JWT and injects User Principal.
	jwtCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+jwtStr))
	_, err = interceptor(jwtCtx, nil, &grpc.UnaryServerInfo{FullMethod: secrav2.AuthService_GetMe_FullMethodName}, func(ctx context.Context, _ any) (any, error) {
		p, ok := auth.PrincipalFromContext(ctx)
		require.True(t, ok)
		assert.Equal(t, domain.ActorTypeUser, p.ActorType)
		assert.Equal(t, u.ID, p.UserID)
		assert.Equal(t, domain.OrgRoleAnalyst, p.OrgRole)
		return "ok", nil
	})
	require.NoError(t, err)

	// 4. Protected gRPC endpoint accepts secra_* Scoped API Token and injects Agent Principal.
	agentCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+apiTokenStr))
	_, err = interceptor(agentCtx, nil, &grpc.UnaryServerInfo{FullMethod: secrav2.AuthService_GetMe_FullMethodName}, func(ctx context.Context, _ any) (any, error) {
		p, ok := auth.PrincipalFromContext(ctx)
		require.True(t, ok)
		assert.Equal(t, domain.ActorTypeAgent, p.ActorType)
		assert.Equal(t, u.ID, p.UserID)
		require.NotNil(t, p.TokenID)
		assert.Equal(t, apiTokenRec.ID, *p.TokenID)
		assert.True(t, p.HasScope(domain.ScopeIntelRead))
		return "ok", nil
	})
	require.NoError(t, err)

	// 5. HTTP Middleware tests.
	var capturedPrincipal *auth.Principal
	protected := authenticator.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPrincipal, _ = auth.PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	// Public /healthz passes.
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// Missing Authorization on /mcp returns 401.
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Valid Scoped API Token on /mcp returns 200 with Agent Principal.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+apiTokenStr)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, capturedPrincipal)
	assert.Equal(t, domain.ActorTypeAgent, capturedPrincipal.ActorType)

	// Valid JWT on /api/v2/auth/me returns 200 with User Principal.
	req = httptest.NewRequest(http.MethodGet, "/api/v2/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, capturedPrincipal)
	assert.Equal(t, domain.ActorTypeUser, capturedPrincipal.ActorType)
}

func TestAuditLoggerAttribution(t *testing.T) {
	auditRepo := &memAuditRepo{}
	logger := auth.NewAuditLogger(auditRepo)

	// System fallback when no principal in context.
	require.NoError(t, logger.Record(context.Background(), "system.boot", "system", "node-1", nil))

	// Agent principal with TokenID.
	uid := uuid.New()
	tid := uuid.New()
	agentCtx := auth.WithPrincipal(context.Background(), &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    uid,
		TokenID:   &tid,
		Scopes:    []string{domain.ScopeTriageWrite},
	})
	require.NoError(t, logger.Record(agentCtx, "triage.update", "vulnerability", "CVE-2026-0001", map[string]any{"status": "investigating"}))

	require.Len(t, auditRepo.entries, 2)
	assert.Equal(t, domain.ActorTypeSystem, auditRepo.entries[0].ActorType)
	assert.Nil(t, auditRepo.entries[0].ActorID)

	assert.Equal(t, domain.ActorTypeAgent, auditRepo.entries[1].ActorType)
	require.NotNil(t, auditRepo.entries[1].ActorID)
	assert.Equal(t, uid, *auditRepo.entries[1].ActorID)
	require.NotNil(t, auditRepo.entries[1].TokenID)
	assert.Equal(t, tid, *auditRepo.entries[1].TokenID)
	assert.Equal(t, "investigating", auditRepo.entries[1].Metadata["status"])
}
