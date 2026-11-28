package grpctransport_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/notify"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
	"github.com/ChangChunCheng/secra/internal/service"
	grpctransport "github.com/ChangChunCheng/secra/internal/transport/grpc"
)

func TestAlertGRPCHandlerIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, cleanup := setupGRPCTestDB(t)
	defer cleanup()

	// Bootstrap admin + default team, plus a non-lead team member.
	boot, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "alert-grpc-pass-123", "admin@alert.local")
	require.NoError(t, err)

	memberHash, err := auth.HashPassword("member-pass-123")
	require.NoError(t, err)
	member := &domain.User{
		Username:     "regular-member",
		Email:        "member@alert.local",
		PasswordHash: memberHash,
		OrgRole:      domain.OrgRoleMember,
	}
	require.NoError(t, repos.Users.Create(ctx, member))
	require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{
		TeamID:   boot.Team.ID,
		UserID:   member.ID,
		TeamRole: domain.TeamRoleMember,
	}))

	jwtMgr, err := auth.NewJWTManager("alert-grpc-jwt-secret", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)

	const webhookSecret = "grpc_hmac_secret_2026"
	var (
		mu             sync.Mutex
		receivedEvents []string
		sigsValid      []bool
	)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		mu.Lock()
		receivedEvents = append(receivedEvents, r.Header.Get(channels.HeaderSECRAEvent))
		sigsValid = append(sigsValid, channels.VerifyWebhookSignature(webhookSecret, raw, r.Header.Get(channels.HeaderSECRASignature)))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	bus := domain.NewInMemoryEventBus()
	alertEngine := notify.NewEngine(notify.EngineDeps{
		Alerts:          repos.Alerts,
		Teams:           repos.Teams,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		Assets:          repos.Assets,
		Registry:        channels.NewRegistry(webhookSrv.Client()),
		BaseURL:         "https://secra.grpc.test",
		MaxRetries:      2,
		RetryBaseDelay:  10 * time.Millisecond,
	})
	alertEngine.RegisterEventHandlers(bus)

	matcher := matching.NewEngine(matching.EngineDeps{
		Assets:          repos.Assets,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})
	matcher.SetOnExposuresDetected(alertEngine.ProcessExposures)
	matcher.RegisterEventHandlers(bus)

	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})

	alertSvc := service.NewAlertService(service.AlertServiceDeps{
		Alerts:    repos.Alerts,
		Teams:     repos.Teams,
		AuditLogs: repos.AuditLogs,
		Engine:    alertEngine,
	})

	alertHandler := grpctransport.NewAlertHandler(alertSvc)
	var _ secrav2.AlertServiceServer = alertHandler

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	srv := googlegrpc.NewServer(
		googlegrpc.UnaryInterceptor(authenticator.UnaryServerInterceptor()),
	)
	secrav2.RegisterAlertServiceServer(srv, alertHandler)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	client := secrav2.NewAlertServiceClient(conn)

	adminJWT, _, err := jwtMgr.Issue(boot.Admin)
	require.NoError(t, err)
	adminCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+adminJWT)

	memberJWT, _, err := jwtMgr.Issue(member)
	require.NoError(t, err)
	memberCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+memberJWT)

	// 1. Unauthenticated call -> Unauthenticated.
	_, err = client.ListNotificationChannels(ctx, &secrav2.ListNotificationChannelsRequest{TeamId: boot.Team.Slug})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	// 2. Non-lead member cannot create a channel -> PermissionDenied.
	cfgStruct, err := structpb.NewStruct(map[string]any{
		"url":    webhookSrv.URL,
		"secret": webhookSecret,
	})
	require.NoError(t, err)
	_, err = client.CreateNotificationChannel(memberCtx, &secrav2.CreateNotificationChannelRequest{
		TeamId:      boot.Team.Slug,
		Name:        "Forbidden Channel",
		ChannelType: secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK,
		Config:      cfgStruct,
		Enabled:     true,
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// 3. Admin creates Webhook channel using Team slug; response masks HMAC secret.
	createChResp, err := client.CreateNotificationChannel(adminCtx, &secrav2.CreateNotificationChannelRequest{
		TeamId:      boot.Team.Slug,
		Name:        "Primary SIEM Webhook",
		ChannelType: secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK,
		Config:      cfgStruct,
		Enabled:     true,
	})
	require.NoError(t, err)
	ch := createChResp.GetChannel()
	require.NotNil(t, ch)
	assert.Equal(t, secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK, ch.GetChannelType())
	assert.Equal(t, service.RedactedSecretPlaceholder, ch.GetConfig().AsMap()["secret"])

	// 4. ListNotificationChannels works for team member & masks secret.
	listChResp, err := client.ListNotificationChannels(memberCtx, &secrav2.ListNotificationChannelsRequest{
		TeamId:      boot.Team.ID.String(),
		ChannelType: secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK,
	})
	require.NoError(t, err)
	require.Len(t, listChResp.GetChannels(), 1)
	assert.Equal(t, service.RedactedSecretPlaceholder, listChResp.GetChannels()[0].GetConfig().AsMap()["secret"])

	// 5. UpdateNotificationChannel updates name cleanly.
	newChName := "SIEM Webhook v2"
	updChResp, err := client.UpdateNotificationChannel(adminCtx, &secrav2.UpdateNotificationChannelRequest{
		TeamId: boot.Team.Slug,
		Id:     ch.GetId(),
		Name:   &newChName,
	})
	require.NoError(t, err)
	assert.Equal(t, newChName, updChResp.GetChannel().GetName())

	// 6. TestNotificationChannel dispatches real signed HTTP webhook!
	testResp, err := client.TestNotificationChannel(adminCtx, &secrav2.TestNotificationChannelRequest{
		TeamId:  boot.Team.Slug,
		Id:      ch.GetId(),
		Message: "gRPC test ping",
	})
	require.NoError(t, err)
	assert.True(t, testResp.GetSuccess())
	mu.Lock()
	require.Len(t, receivedEvents, 1)
	assert.Equal(t, "alert.test", receivedEvents[0])
	assert.True(t, sigsValid[0])
	mu.Unlock()

	// 7. CreateAlertRule -> ListAlertRules -> UpdateAlertRule.
	createRuleResp, err := client.CreateAlertRule(adminCtx, &secrav2.CreateAlertRuleRequest{
		TeamId: boot.Team.Slug,
		Name:   "Global Critical KEV Rule",
		Conditions: &secrav2.AlertRuleConditions{
			MinSeverity:   secrav2.Severity_SEVERITY_HIGH,
			KevOnly:       false,
			Regions:       []string{"US", "GLOBAL"},
			IncludePreCve: true,
		},
		ChannelIds:   []string{ch.GetId()},
		DeliveryMode: secrav2.DeliveryMode_DELIVERY_MODE_IMMEDIATE,
		Timezone:     "UTC",
		Enabled:      true,
	})
	require.NoError(t, err)
	rule := createRuleResp.GetRule()
	require.NotNil(t, rule)
	assert.Equal(t, secrav2.DeliveryMode_DELIVERY_MODE_IMMEDIATE, rule.GetDeliveryMode())
	assert.Equal(t, []string{ch.GetId()}, rule.GetChannelIds())

	listRulesResp, err := client.ListAlertRules(memberCtx, &secrav2.ListAlertRulesRequest{
		TeamId: boot.Team.Slug,
	})
	require.NoError(t, err)
	require.Len(t, listRulesResp.GetRules(), 1)

	updRuleName := "Global High+ Rule"
	updRuleResp, err := client.UpdateAlertRule(adminCtx, &secrav2.UpdateAlertRuleRequest{
		TeamId: boot.Team.Slug,
		Id:     rule.GetId(),
		Name:   &updRuleName,
	})
	require.NoError(t, err)
	assert.Equal(t, updRuleName, updRuleResp.GetRule().GetName())

	// 8. Ingest a published CRITICAL advisory to trigger live immediate delivery and query via ListAlertDeliveries!
	now := time.Now().UTC()
	score := 9.8
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "nvd",
		ExternalID:  "CVE-2026-9100",
		Region:      "US",
		Title:       "Critical Remote Code Execution in Enterprise Proxy",
		Summary:     "Unauthenticated RCE via malformed HTTP/2 frame.",
		CVEIDs:      []string{"CVE-2026-9100"},
		Severity:    domain.SeverityCritical,
		CVSSScore:   &score,
		PublishedAt: &now,
	})
	require.NoError(t, err)

	mu.Lock()
	require.Len(t, receivedEvents, 2)
	assert.Equal(t, "alert.triggered", receivedEvents[1])
	assert.True(t, sigsValid[1])
	mu.Unlock()

	delivResp, err := client.ListAlertDeliveries(memberCtx, &secrav2.ListAlertDeliveriesRequest{
		TeamId:      boot.Team.Slug,
		AlertRuleId: rule.GetId(),
		Status:      "sent",
	})
	require.NoError(t, err)
	require.Len(t, delivResp.GetDeliveries(), 1)
	d := delivResp.GetDeliveries()[0]
	assert.Equal(t, "sent", d.GetStatus())
	assert.Equal(t, int32(1), d.GetAttemptCount())
	assert.Equal(t, newChName, d.GetChannelName())
	assert.Equal(t, secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK, d.GetChannelType())
	assert.NotNil(t, d.GetSentAt())

	// 9. DeleteAlertRule & DeleteNotificationChannel.
	delRuleResp, err := client.DeleteAlertRule(adminCtx, &secrav2.DeleteAlertRuleRequest{
		TeamId: boot.Team.Slug,
		Id:     rule.GetId(),
	})
	require.NoError(t, err)
	assert.True(t, delRuleResp.GetDeleted())

	delChResp, err := client.DeleteNotificationChannel(adminCtx, &secrav2.DeleteNotificationChannelRequest{
		TeamId: boot.Team.Slug,
		Id:     ch.GetId(),
	})
	require.NoError(t, err)
	assert.True(t, delChResp.GetDeleted())
}
