package service_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/notify"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
	"github.com/ChangChunCheng/secra/internal/service"
)

func TestAlertServiceIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, bus, cleanup := setupServiceTestDB(t)
	defer cleanup()

	// Seed users with distinct RBAC roles and teams.
	hash, err := auth.HashPassword("alert-pass-123")
	require.NoError(t, err)

	admin := &domain.User{Username: "alert-admin", Email: "alert-admin@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleAdmin}
	analyst := &domain.User{Username: "alert-analyst", Email: "alert-analyst@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleAnalyst}
	leadA := &domain.User{Username: "team-a-lead", Email: "leada@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember}
	memberA := &domain.User{Username: "team-a-member", Email: "membera@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember}
	outsider := &domain.User{Username: "alert-outsider", Email: "outsider-a@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember}
	for _, u := range []*domain.User{admin, analyst, leadA, memberA, outsider} {
		require.NoError(t, repos.Users.Create(ctx, u))
	}

	teamA := &domain.Team{Slug: "sec-ops", Name: "Security Operations"}
	teamB := &domain.Team{Slug: "cloud-infra", Name: "Cloud Infrastructure"}
	require.NoError(t, repos.Teams.Create(ctx, teamA))
	require.NoError(t, repos.Teams.Create(ctx, teamB))
	require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{TeamID: teamA.ID, UserID: leadA.ID, TeamRole: domain.TeamRoleLead}))
	require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{TeamID: teamA.ID, UserID: memberA.ID, TeamRole: domain.TeamRoleMember}))

	adminCtx := userCtx(ctx, admin)
	analystCtx := userCtx(ctx, analyst)
	leadACtx := userCtx(ctx, leadA)
	memberACtx := userCtx(ctx, memberA)
	outsiderCtx := userCtx(ctx, outsider)

	// Mock HTTP webhook receiver verifying HMAC signatures and capturing payloads.
	const hmacSecret = "whsec_integration_test_987"
	var (
		mu             sync.Mutex
		webhookEvents  []string
		webhookBodies  []map[string]any
		webhookSigsOK  []bool
		failNextReturn atomic.Bool
	)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failNextReturn.Load() {
			http.Error(w, "downstream error", http.StatusInternalServerError)
			return
		}
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		sigOK := channels.VerifyWebhookSignature(hmacSecret, raw, r.Header.Get(channels.HeaderSECRASignature))

		mu.Lock()
		webhookEvents = append(webhookEvents, r.Header.Get(channels.HeaderSECRAEvent))
		webhookBodies = append(webhookBodies, body)
		webhookSigsOK = append(webhookSigsOK, sigOK)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	// Wire Matching Engine + Alert Engine + DigestScheduler + Ingestion Pipeline + Services.
	alertEngine := notify.NewEngine(notify.EngineDeps{
		Alerts:          repos.Alerts,
		Teams:           repos.Teams,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		Assets:          repos.Assets,
		Registry:        channels.NewRegistry(webhookSrv.Client()),
		BaseURL:         "https://secra.test",
		MaxRetries:      2,
		RetryBaseDelay:  10 * time.Millisecond,
	})
	alertEngine.RegisterEventHandlers(bus)

	scheduler := notify.NewDigestScheduler(alertEngine)
	require.NoError(t, scheduler.Start(ctx))
	defer scheduler.Stop()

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
		Scheduler: scheduler,
	})

	// 1. RBAC checks: unauthenticated, outsider, and regular team member cannot create channels.
	_, err = alertSvc.CreateNotificationChannel(ctx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "NoAuth",
		ChannelType: domain.ChannelTypeWebhook,
		Config:      map[string]any{"url": webhookSrv.URL},
		Enabled:     true,
	})
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	_, err = alertSvc.CreateNotificationChannel(outsiderCtx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "Outsider",
		ChannelType: domain.ChannelTypeWebhook,
		Config:      map[string]any{"url": webhookSrv.URL},
		Enabled:     true,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = alertSvc.CreateNotificationChannel(memberACtx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "MemberNotLead",
		ChannelType: domain.ChannelTypeWebhook,
		Config:      map[string]any{"url": webhookSrv.URL},
		Enabled:     true,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 2. Team Lead creates Webhook channel with HMAC secret -> returned config must redact secret!
	webhookCh, err := alertSvc.CreateNotificationChannel(leadACtx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "SOC Webhook",
		ChannelType: domain.ChannelTypeWebhook,
		Config: map[string]any{
			"url":    webhookSrv.URL,
			"secret": hmacSecret,
		},
		Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, service.RedactedSecretPlaceholder, webhookCh.ConfigEncrypted["secret"])
	assert.Equal(t, webhookSrv.URL, webhookCh.ConfigEncrypted["url"])

	// Analyst creates Email channel (redacts password) & Slack channel (masks webhook token suffix).
	emailCh, err := alertSvc.CreateNotificationChannel(analystCtx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "SecOps Email",
		ChannelType: domain.ChannelTypeEmail,
		Config: map[string]any{
			"host":     "smtp.internal.local",
			"port":     587,
			"username": "secra@internal.local",
			"password": "super-secret-smtp-password",
			"to":       []string{"soc@internal.local"},
		},
		Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, service.RedactedSecretPlaceholder, emailCh.ConfigEncrypted["password"])

	slackCh, err := alertSvc.CreateNotificationChannel(adminCtx, service.CreateNotificationChannelInput{
		TeamID:      teamA.ID,
		Name:        "SecOps Slack",
		ChannelType: domain.ChannelTypeSlack,
		Config: map[string]any{
			"webhook_url": "https://hooks.slack.com/services/T12345/B67890/SuperSecretTokenXYZ",
		},
		Enabled: true,
	})
	require.NoError(t, err)
	assert.Contains(t, slackCh.ConfigEncrypted["webhook_url"], service.RedactedSecretPlaceholder)
	assert.NotContains(t, slackCh.ConfigEncrypted["webhook_url"], "SuperSecretTokenXYZ")

	// Team B channel (used to verify cross-team rule assignment is rejected).
	teamBCh, err := alertSvc.CreateNotificationChannel(adminCtx, service.CreateNotificationChannelInput{
		TeamID:      teamB.ID,
		Name:        "Team B Webhook",
		ChannelType: domain.ChannelTypeWebhook,
		Config:      map[string]any{"url": webhookSrv.URL},
		Enabled:     true,
	})
	require.NoError(t, err)

	// 3. Regular team member CAN read channels (with secrets still masked), outsider CANNOT.
	listed, page, err := alertSvc.ListNotificationChannels(memberACtx, domain.ChannelFilter{TeamID: teamA.ID})
	require.NoError(t, err)
	assert.Equal(t, int64(3), page.TotalCount)
	for _, ch := range listed {
		if ch.ID == webhookCh.ID {
			assert.Equal(t, service.RedactedSecretPlaceholder, ch.ConfigEncrypted["secret"])
		}
		if ch.ID == emailCh.ID {
			assert.Equal(t, service.RedactedSecretPlaceholder, ch.ConfigEncrypted["password"])
		}
	}
	_, _, err = alertSvc.ListNotificationChannels(outsiderCtx, domain.ChannelFilter{TeamID: teamA.ID})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 4. Partial update echoing back redacted placeholder preserves the real HMAC secret!
	renamed := "SOC Primary Webhook"
	updatedCh, err := alertSvc.UpdateNotificationChannel(leadACtx, service.UpdateNotificationChannelInput{
		TeamID:    teamA.ID,
		ChannelID: webhookCh.ID,
		Name:      &renamed,
		Config: map[string]any{
			"url":    webhookSrv.URL,
			"secret": service.RedactedSecretPlaceholder,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, renamed, updatedCh.Name)
	assert.Equal(t, service.RedactedSecretPlaceholder, updatedCh.ConfigEncrypted["secret"])

	// 5. TestNotificationChannel verifies real unredacted HMAC secret is intact and signs the request!
	testRes, err := alertSvc.TestNotificationChannel(leadACtx, teamA.ID, webhookCh.ID, "Hello SECRA webhook!")
	require.NoError(t, err)
	assert.True(t, testRes.Success)
	assert.GreaterOrEqual(t, testRes.LatencyMS, int32(0))

	mu.Lock()
	require.Len(t, webhookEvents, 1)
	assert.Equal(t, "alert.test", webhookEvents[0])
	assert.True(t, webhookSigsOK[0], "HMAC signature must match preserved secret")
	mu.Unlock()

	// TestNotificationChannel against failing endpoint returns Success=false without gRPC/domain error.
	failNextReturn.Store(true)
	failRes, err := alertSvc.TestNotificationChannel(leadACtx, teamA.ID, webhookCh.ID, "Should fail")
	require.NoError(t, err)
	assert.False(t, failRes.Success)
	assert.Contains(t, failRes.Message, "HTTP 500")
	failNextReturn.Store(false)

	// 6. AlertRule creation validation & CRUD.
	// Reject cross-team channel ID.
	_, err = alertSvc.CreateAlertRule(leadACtx, service.CreateAlertRuleInput{
		TeamID:       teamA.ID,
		Name:         "Cross-team invalid",
		ChannelIDs:   []uuid.UUID{teamBCh.ID},
		DeliveryMode: domain.DeliveryModeImmediate,
		Enabled:      true,
	})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Reject digest mode with invalid cron/timezone.
	_, err = alertSvc.CreateAlertRule(leadACtx, service.CreateAlertRuleInput{
		TeamID:       teamA.ID,
		Name:         "Bad Digest",
		ChannelIDs:   []uuid.UUID{webhookCh.ID},
		DeliveryMode: domain.DeliveryModeDigest,
		DigestCron:   "bad cron",
		Timezone:     "UTC",
		Enabled:      true,
	})
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	// Create valid immediate rule matching Team A confirmed exposures >= HIGH.
	immRule, err := alertSvc.CreateAlertRule(leadACtx, service.CreateAlertRuleInput{
		TeamID: teamA.ID,
		Name:   "Confirmed Exposed High+",
		Conditions: domain.AlertRuleConditions{
			MatchTeamAssets:    true,
			MinMatchConfidence: domain.MatchConfidenceConfirmedAffected,
			MinSeverity:        domain.SeverityHigh,
		},
		ChannelIDs:   []uuid.UUID{webhookCh.ID},
		DeliveryMode: domain.DeliveryModeImmediate,
		Timezone:     "Asia/Taipei",
		Enabled:      true,
	})
	require.NoError(t, err)

	// Create valid digest rule and verify scheduler registered it.
	digestRule, err := alertSvc.CreateAlertRule(leadACtx, service.CreateAlertRuleInput{
		TeamID: teamA.ID,
		Name:   "Daily Summary",
		Conditions: domain.AlertRuleConditions{
			MinSeverity: domain.SeverityMedium,
		},
		ChannelIDs:   []uuid.UUID{webhookCh.ID},
		DeliveryMode: domain.DeliveryModeDigest,
		DigestCron:   "0 8 * * *",
		Timezone:     "Asia/Taipei",
		Enabled:      true,
	})
	require.NoError(t, err)
	_, scheduled := scheduler.NextRun(digestRule.ID)
	assert.True(t, scheduled)

	// 7. End-to-end Ingestion -> Exposure Matching -> Alert Engine -> PostgreSQL alert_deliveries!
	asset := &domain.Asset{
		TeamID:      teamA.ID,
		Name:        "Core-FortiGate",
		AssetType:   "firmware",
		VendorNorm:  "fortinet",
		ProductNorm: "fortios",
		Version:     "7.2.4",
	}
	require.NoError(t, repos.Assets.Create(ctx, asset))

	now := time.Now().UTC()
	score := 9.6
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "fortinet",
		ExternalID:  "FG-IR-26-777",
		Region:      "GLOBAL",
		Title:       "FortiOS Critical RCE",
		Summary:     "Affects FortiOS 7.2.0 through 7.2.6.",
		CVEIDs:      []string{"CVE-2026-7777"},
		Severity:    domain.SeverityCritical,
		CVSSScore:   &score,
		PublishedAt: &now,
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "fortinet",
				ProductNorm:           "fortios",
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "7.2.0",
				VersionStartInclusive: true,
				VersionEnd:            "7.2.7",
				VersionEndInclusive:   false,
				FixedVersion:          "7.2.7",
			},
		},
	})
	require.NoError(t, err)

	// Verify webhook received alert.triggered with valid HMAC and matched asset!
	mu.Lock()
	require.Len(t, webhookEvents, 2) // 1 test + 1 triggered
	assert.Equal(t, "alert.triggered", webhookEvents[1])
	assert.True(t, webhookSigsOK[1])
	assert.Equal(t, float64(1), webhookBodies[1]["item_count"])
	mu.Unlock()

	// Verify delivery recorded in PostgreSQL and readable via AlertService.ListAlertDeliveries!
	deliveries, delPage, err := alertSvc.ListAlertDeliveries(memberACtx, domain.AlertDeliveryFilter{
		TeamID:      teamA.ID,
		AlertRuleID: &immRule.ID,
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), delPage.TotalCount)
	assert.Equal(t, domain.DeliveryStatusSent, deliveries[0].Status)
	assert.Equal(t, 1, deliveries[0].AttemptCount)
	assert.Equal(t, renamed, deliveries[0].ChannelName)
	assert.Equal(t, immRule.Name, deliveries[0].AlertRuleName)

	// 8. Delete rule & channel cleanly, and verify audit logs were emitted for mutations.
	require.NoError(t, alertSvc.DeleteAlertRule(leadACtx, teamA.ID, digestRule.ID))
	_, stillScheduled := scheduler.NextRun(digestRule.ID)
	assert.False(t, stillScheduled)
	require.NoError(t, alertSvc.DeleteNotificationChannel(leadACtx, teamA.ID, emailCh.ID))

	auditLogs, auditTotal, err := repos.AuditLogs.List(ctx, domain.AuditLogFilter{
		Page: domain.PageRequest{Page: 1, PageSize: 50},
	})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, auditTotal, int64(7))
	actions := make(map[string]bool)
	for _, l := range auditLogs {
		actions[l.Action] = true
	}
	assert.True(t, actions["notification_channel.create"])
	assert.True(t, actions["notification_channel.update"])
	assert.True(t, actions["notification_channel.test"])
	assert.True(t, actions["notification_channel.delete"])
	assert.True(t, actions["alert_rule.create"])
	assert.True(t, actions["alert_rule.delete"])
}
