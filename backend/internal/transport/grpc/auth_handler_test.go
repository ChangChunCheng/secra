package grpctransport_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	transportgrpc "github.com/ChangChunCheng/secra/internal/transport/grpc"
)

func TestMapDomainError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode codes.Code
	}{
		{name: "nil", err: nil, wantCode: codes.OK},
		{name: "not found", err: fmt.Errorf("missing: %w", domain.ErrNotFound), wantCode: codes.NotFound},
		{name: "conflict", err: fmt.Errorf("dup: %w", domain.ErrConflict), wantCode: codes.AlreadyExists},
		{name: "unauthorized", err: domain.ErrUnauthorized, wantCode: codes.Unauthenticated},
		{name: "forbidden", err: domain.ErrForbidden, wantCode: codes.PermissionDenied},
		{name: "invalid input", err: domain.ErrInvalidInput, wantCode: codes.InvalidArgument},
		{name: "context canceled", err: context.Canceled, wantCode: codes.Canceled},
		{name: "deadline exceeded", err: context.DeadlineExceeded, wantCode: codes.DeadlineExceeded},
		{name: "unknown internal", err: errors.New("sql connection refused"), wantCode: codes.Internal},
		{name: "existing grpc status", err: status.Error(codes.Unavailable, "down"), wantCode: codes.Unavailable},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapped := transportgrpc.MapDomainError(tc.err)
			assert.Equal(t, tc.wantCode, status.Code(mapped))
			if tc.wantCode == codes.Internal {
				assert.NotContains(t, mapped.Error(), "sql connection refused")
			}
		})
	}
}

func TestAuthAndTeamGRPCHandlersIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_grpc_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err)
	defer func() { _ = pgContainer.Terminate(context.Background()) }()

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err)
	defer func() { _ = wrapper.Close() }()

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err)

	repos := storage.NewRepositories(wrapper.DB)
	_, err = auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "super-secret-admin", "admin@secra.local")
	require.NoError(t, err)

	provider := auth.NewLocalAuthProvider(repos.Users)
	jwtMgr, err := auth.NewJWTManager("grpc-test-secret", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)

	authSvc := service.NewAuthService(provider, jwtMgr, tokenMgr, repos.Users, repos.Teams, repos.APITokens, repos.AuditLogs)
	teamSvc := service.NewTeamService(repos.Teams, repos.Users, repos.AuditLogs)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	srv := googlegrpc.NewServer(
		googlegrpc.UnaryInterceptor(authenticator.UnaryServerInterceptor()),
	)
	secrav2.RegisterAuthServiceServer(srv, transportgrpc.NewAuthHandler(authSvc))
	secrav2.RegisterTeamServiceServer(srv, transportgrpc.NewTeamHandler(teamSvc))

	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	authClient := secrav2.NewAuthServiceClient(conn)
	teamClient := secrav2.NewTeamServiceClient(conn)

	withBearer := func(token string) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	}

	// 1. Unauthenticated GetMe fails with Unauthenticated.
	_, err = authClient.GetMe(ctx, &secrav2.GetMeRequest{})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	// 2. Public Login succeeds and returns JWT.
	loginResp, err := authClient.Login(ctx, &secrav2.LoginRequest{
		Username: "admin",
		Password: "super-secret-admin",
	})
	require.NoError(t, err)
	require.NotEmpty(t, loginResp.GetAccessToken())
	assert.Equal(t, secrav2.OrgRole_ORG_ROLE_ADMIN, loginResp.GetUser().GetOrgRole())

	adminCtx := withBearer(loginResp.GetAccessToken())

	// 3. GetMe with JWT returns admin and default team.
	meResp, err := authClient.GetMe(adminCtx, &secrav2.GetMeRequest{})
	require.NoError(t, err)
	assert.Equal(t, "admin", meResp.GetUser().GetUsername())
	require.Len(t, meResp.GetTeams(), 1)
	assert.Equal(t, auth.DefaultTeamSlug, meResp.GetTeams()[0].GetTeamSlug())

	// 4. Create member user via gRPC, log in as member, verify PermissionDenied on admin RPCs.
	createdMember, err := authClient.CreateUser(adminCtx, &secrav2.CreateUserRequest{
		Username: "alice",
		Email:    "alice@secra.local",
		Password: "alice-password",
		OrgRole:  secrav2.OrgRole_ORG_ROLE_MEMBER,
		Locale:   "zh-TW",
		Timezone: "Asia/Taipei",
	})
	require.NoError(t, err)
	memberID := createdMember.GetUser().GetId()

	aliceLogin, err := authClient.Login(ctx, &secrav2.LoginRequest{
		Username: "alice",
		Password: "alice-password",
	})
	require.NoError(t, err)
	aliceCtx := withBearer(aliceLogin.GetAccessToken())

	_, err = authClient.ListUsers(aliceCtx, &secrav2.ListUsersRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Member updates own locale via PATCH UpdateUser.
	jaLocale := "ja"
	updatedAlice, err := authClient.UpdateUser(aliceCtx, &secrav2.UpdateUserRequest{
		Id:     memberID,
		Locale: &jaLocale,
	})
	require.NoError(t, err)
	assert.Equal(t, "ja", updatedAlice.GetUser().GetLocale())

	// 5. TeamService end-to-end via gRPC.
	createdTeam, err := teamClient.CreateTeam(adminCtx, &secrav2.CreateTeamRequest{
		Slug:        "cloud-sec",
		Name:        "Cloud Security",
		Description: "Cloud infra team",
	})
	require.NoError(t, err)
	teamID := createdTeam.GetTeam().GetId()

	_, err = teamClient.AddTeamMember(adminCtx, &secrav2.AddTeamMemberRequest{
		TeamId:   teamID,
		UserId:   memberID,
		TeamRole: secrav2.TeamRole_TEAM_ROLE_LEAD,
	})
	require.NoError(t, err)

	// Alice (as team lead) updates team description.
	newDesc := "Cloud security & SBOM"
	updatedTeam, err := teamClient.UpdateTeam(aliceCtx, &secrav2.UpdateTeamRequest{
		Id:          "cloud-sec",
		Description: &newDesc,
	})
	require.NoError(t, err)
	assert.Equal(t, newDesc, updatedTeam.GetTeam().GetDescription())

	membersResp, err := teamClient.ListTeamMembers(aliceCtx, &secrav2.ListTeamMembersRequest{
		TeamId: "cloud-sec",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), membersResp.GetPage().GetTotalCount())

	// 6. Create Scoped API Token (admin) and call gRPC endpoints using secra_* Bearer token!
	exp := time.Now().UTC().Add(24 * time.Hour)
	tokenResp, err := authClient.CreateAPIToken(adminCtx, &secrav2.CreateAPITokenRequest{
		Name:      "ci-agent",
		TeamId:    teamID,
		Scopes:    []string{domain.ScopeAdmin, domain.ScopeIntelRead},
		ExpiresAt: timestamppb.New(exp),
	})
	require.NoError(t, err)
	require.True(t, auth.IsAPIToken(tokenResp.GetToken()))

	agentCtx := withBearer(tokenResp.GetToken())
	listUsersResp, err := authClient.ListUsers(agentCtx, &secrav2.ListUsersRequest{})
	require.NoError(t, err)
	assert.Equal(t, int64(2), listUsersResp.GetPage().GetTotalCount())

	// Agent revokes its own token -> subsequent call fails with Unauthenticated!
	revokedResp, err := authClient.RevokeAPIToken(agentCtx, &secrav2.RevokeAPITokenRequest{
		Id: tokenResp.GetApiToken().GetId(),
	})
	require.NoError(t, err)
	assert.NotNil(t, revokedResp.GetApiToken().GetRevokedAt())

	_, err = authClient.ListUsers(agentCtx, &secrav2.ListUsersRequest{})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	// 7. AuditLogs via gRPC includes agent-attributed api_token.revoke with TokenId populated.
	auditResp, err := authClient.ListAuditLogs(adminCtx, &secrav2.ListAuditLogsRequest{
		Action: "api_token.revoke",
	})
	require.NoError(t, err)
	require.Len(t, auditResp.GetAuditLogs(), 1)
	assert.Equal(t, string(domain.ActorTypeAgent), auditResp.GetAuditLogs()[0].GetActorType())
	assert.Equal(t, tokenResp.GetApiToken().GetId(), auditResp.GetAuditLogs()[0].GetTokenId())
}
