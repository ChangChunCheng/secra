package notify_test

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

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

func TestMatchesRuleConditionsMatrix(t *testing.T) {
	teamID := uuid.New()
	otherTeamID := uuid.New()
	baseRule := func(cond domain.AlertRuleConditions) *domain.AlertRule {
		return &domain.AlertRule{
			ID:         uuid.New(),
			TeamID:     teamID,
			Name:       "test-rule",
			Conditions: cond,
			Enabled:    true,
		}
	}

	cand := notify.AlertCandidate{
		EntityKey:           "vuln:1",
		CVEID:               "CVE-2026-1001",
		Severity:            domain.SeverityHigh,
		IsKEV:               true,
		IsPreCVE:            false,
		Regions:             []string{"TW", "US"},
		SourceSlugs:         []string{"twcert", "nvd"},
		TeamID:              &teamID,
		TeamMatched:         true,
		BestMatchConfidence: domain.MatchConfidenceConfirmedAffected,
	}

	t.Run("disabled rule never matches", func(t *testing.T) {
		r := baseRule(domain.AlertRuleConditions{})
		r.Enabled = false
		assert.False(t, notify.MatchesRule(r, cand))
	})

	t.Run("min_severity rank comparison", func(t *testing.T) {
		assert.True(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{MinSeverity: domain.SeverityHigh}), cand))
		assert.True(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{MinSeverity: domain.SeverityMedium}), cand))
		assert.False(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{MinSeverity: domain.SeverityCritical}), cand))
	})

	t.Run("kev_only filter", func(t *testing.T) {
		r := baseRule(domain.AlertRuleConditions{KEVOnly: true})
		assert.True(t, notify.MatchesRule(r, cand))
		nonKEV := cand
		nonKEV.IsKEV = false
		assert.False(t, notify.MatchesRule(r, nonKEV))
	})

	t.Run("regions and source_slugs allowlists are case-insensitive", func(t *testing.T) {
		assert.True(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{
			Regions:     []string{"tw"},
			SourceSlugs: []string{"TWCERT"},
		}), cand))
		assert.False(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{
			Regions: []string{"JP"},
		}), cand))
		assert.False(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{
			SourceSlugs: []string{"cisco"},
		}), cand))
	})

	t.Run("include_pre_cve toggle", func(t *testing.T) {
		preCVE := cand
		preCVE.IsPreCVE = true
		preCVE.CVEID = ""
		assert.False(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{IncludePreCVE: false}), preCVE))
		assert.True(t, notify.MatchesRule(baseRule(domain.AlertRuleConditions{IncludePreCVE: true}), preCVE))
	})

	t.Run("match_team_assets and min_match_confidence threshold", func(t *testing.T) {
		confirmedRule := baseRule(domain.AlertRuleConditions{
			MatchTeamAssets:    true,
			MinMatchConfidence: domain.MatchConfidenceConfirmedAffected,
		})
		potentialRule := baseRule(domain.AlertRuleConditions{
			MatchTeamAssets:    true,
			MinMatchConfidence: domain.MatchConfidencePotential,
		})

		// Confirmed matches both confirmed-only and potential-or-better rules.
		assert.True(t, notify.MatchesRule(confirmedRule, cand))
		assert.True(t, notify.MatchesRule(potentialRule, cand))

		// Potential fails confirmed-only rule, passes potential rule.
		potCand := cand
		potCand.BestMatchConfidence = domain.MatchConfidencePotential
		assert.False(t, notify.MatchesRule(confirmedRule, potCand))
		assert.True(t, notify.MatchesRule(potentialRule, potCand))

		// Unmatched fails both.
		unmatched := cand
		unmatched.TeamMatched = false
		assert.False(t, notify.MatchesRule(confirmedRule, unmatched))
		assert.False(t, notify.MatchesRule(potentialRule, unmatched))

		// Different team fails.
		wrongTeam := cand
		wrongTeam.TeamID = &otherTeamID
		assert.False(t, notify.MatchesRule(confirmedRule, wrongTeam))
	})

	t.Run("ParseConditionsMap handles aliases", func(t *testing.T) {
		parsed := notify.ParseConditionsMap(map[string]any{
			"match_team_assets": true,
			"match_confidence":  "confirmed_affected",
			"min_severity":      "high",
			"kev_only":          true,
			"regions":           []any{"TW", "US"},
			"source_slugs":      []string{"fortinet"},
			"include_pre_cve":   true,
		})
		assert.True(t, parsed.MatchTeamAssets)
		assert.Equal(t, domain.MatchConfidenceConfirmedAffected, parsed.MinMatchConfidence)
		assert.Equal(t, domain.SeverityHigh, parsed.MinSeverity)
		assert.True(t, parsed.KEVOnly)
		assert.Equal(t, []string{"TW", "US"}, parsed.Regions)
		assert.Equal(t, []string{"fortinet"}, parsed.SourceSlugs)
		assert.True(t, parsed.IncludePreCVE)
	})
}

func TestComputeDedupKeySignificanceChanges(t *testing.T) {
	ruleID := uuid.New()
	entity := "vuln:11111111-1111-1111-1111-111111111111"

	k1 := notify.ComputeDedupKey(ruleID, entity, domain.SeverityHigh, false, false)
	k1Dup := notify.ComputeDedupKey(ruleID, "VULN:11111111-1111-1111-1111-111111111111", domain.SeverityHigh, false, false)
	assert.Equal(t, k1, k1Dup, "identical significance must produce identical dedup_key")

	kEscalated := notify.ComputeDedupKey(ruleID, entity, domain.SeverityCritical, false, false)
	assert.NotEqual(t, k1, kEscalated, "severity escalation must produce new dedup_key")

	kKEV := notify.ComputeDedupKey(ruleID, entity, domain.SeverityHigh, true, false)
	assert.NotEqual(t, k1, kKEV, "KEV addition must produce new dedup_key")

	kFixed := notify.ComputeDedupKey(ruleID, entity, domain.SeverityHigh, false, true)
	assert.NotEqual(t, k1, kFixed, "fixed version availability must produce new dedup_key")
}

// --- In-memory test doubles for Engine & DigestScheduler tests ---

type memAlertRepo struct {
	mu         sync.Mutex
	channels   map[uuid.UUID]*domain.NotificationChannel
	rules      map[uuid.UUID]*domain.AlertRule
	deliveries []*domain.AlertDelivery
	dedupSet   map[string]bool
}

func newMemAlertRepo() *memAlertRepo {
	return &memAlertRepo{
		channels: make(map[uuid.UUID]*domain.NotificationChannel),
		rules:    make(map[uuid.UUID]*domain.AlertRule),
		dedupSet: make(map[string]bool),
	}
}

func (m *memAlertRepo) CreateChannel(_ context.Context, ch *domain.NotificationChannel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ch.ID == uuid.Nil {
		ch.ID = uuid.New()
	}
	cp := *ch
	m.channels[ch.ID] = &cp
	return nil
}

func (m *memAlertRepo) GetChannelByID(_ context.Context, teamID, id uuid.UUID) (*domain.NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.channels[id]
	if !ok || ch.TeamID != teamID {
		return nil, domain.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

func (m *memAlertRepo) ListChannels(_ context.Context, filter domain.ChannelFilter) ([]*domain.NotificationChannel, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domain.NotificationChannel
	for _, ch := range m.channels {
		if ch.TeamID == filter.TeamID && (filter.ChannelType == "" || ch.ChannelType == filter.ChannelType) {
			cp := *ch
			out = append(out, &cp)
		}
	}
	return out, int64(len(out)), nil
}

func (m *memAlertRepo) ListChannelsByIDs(_ context.Context, ids []uuid.UUID) ([]*domain.NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domain.NotificationChannel
	for _, id := range ids {
		if ch, ok := m.channels[id]; ok {
			cp := *ch
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memAlertRepo) UpdateChannel(_ context.Context, ch *domain.NotificationChannel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *ch
	m.channels[ch.ID] = &cp
	return nil
}

func (m *memAlertRepo) DeleteChannel(_ context.Context, _, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.channels, id)
	return nil
}

func (m *memAlertRepo) CreateRule(_ context.Context, r *domain.AlertRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	cp := *r
	m.rules[r.ID] = &cp
	return nil
}

func (m *memAlertRepo) GetRuleByID(_ context.Context, teamID, id uuid.UUID) (*domain.AlertRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rules[id]
	if !ok || r.TeamID != teamID {
		return nil, domain.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (m *memAlertRepo) ListRules(_ context.Context, filter domain.AlertRuleFilter) ([]*domain.AlertRule, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domain.AlertRule
	for _, r := range m.rules {
		if r.TeamID == filter.TeamID {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out, int64(len(out)), nil
}

func (m *memAlertRepo) ListEnabledRules(_ context.Context, mode domain.DeliveryMode) ([]*domain.AlertRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domain.AlertRule
	for _, r := range m.rules {
		if r.Enabled && (mode == "" || r.DeliveryMode == mode) {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memAlertRepo) UpdateRule(_ context.Context, r *domain.AlertRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *r
	m.rules[r.ID] = &cp
	return nil
}

func (m *memAlertRepo) DeleteRule(_ context.Context, _, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rules, id)
	return nil
}

func (m *memAlertRepo) CreateDelivery(_ context.Context, d *domain.AlertDelivery) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := d.AlertRuleID.String() + "|" + d.ChannelID.String() + "|" + d.DedupKey
	if m.dedupSet[key] {
		return false, nil
	}
	m.dedupSet[key] = true
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	cp := *d
	m.deliveries = append(m.deliveries, &cp)
	return true, nil
}

func (m *memAlertRepo) UpdateDeliveryStatus(_ context.Context, id uuid.UUID, status domain.DeliveryStatus, attemptCount int, lastError string, sentAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deliveries {
		if d.ID == id {
			d.Status = status
			d.AttemptCount = attemptCount
			d.LastError = lastError
			d.SentAt = sentAt
			return nil
		}
	}
	return domain.ErrNotFound
}

func (m *memAlertRepo) ListDeliveries(_ context.Context, _ domain.AlertDeliveryFilter) ([]*domain.AlertDeliveryView, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*domain.AlertDeliveryView, 0, len(m.deliveries))
	for _, d := range m.deliveries {
		out = append(out, &domain.AlertDeliveryView{
			ID:             d.ID,
			AlertRuleID:    d.AlertRuleID,
			ChannelID:      d.ChannelID,
			DedupKey:       d.DedupKey,
			Status:         d.Status,
			AttemptCount:   d.AttemptCount,
			LastError:      d.LastError,
			PayloadSummary: d.PayloadSummary,
			SentAt:         d.SentAt,
			CreatedAt:      d.CreatedAt,
		})
	}
	return out, int64(len(out)), nil
}

type stubVulnRepo struct {
	domain.VulnerabilityRepository
	items []*domain.Vulnerability
}

func (s *stubVulnRepo) Search(_ context.Context, _ domain.VulnerabilityFilter) ([]*domain.Vulnerability, int64, error) {
	return s.items, int64(len(s.items)), nil
}

func (s *stubVulnRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.Vulnerability, error) {
	for _, v := range s.items {
		if v.ID == id {
			return v, nil
		}
	}
	return nil, domain.ErrNotFound
}

type stubAdvRepo struct {
	domain.AdvisoryRepository
	items []*domain.Advisory
}

func (s *stubAdvRepo) List(_ context.Context, _ domain.AdvisoryFilter) ([]*domain.Advisory, int64, error) {
	return s.items, int64(len(s.items)), nil
}

func (s *stubAdvRepo) ListAffectedPackagesByAdvisoryID(_ context.Context, _ uuid.UUID) ([]*domain.AffectedPackage, error) {
	return nil, nil
}

func (s *stubAdvRepo) ListAffectedPackagesByVulnerabilityID(_ context.Context, _ uuid.UUID) ([]*domain.AffectedPackage, error) {
	return nil, nil
}

func (s *stubAdvRepo) ListByVulnerabilityID(_ context.Context, _ uuid.UUID) ([]*domain.Advisory, error) {
	return nil, nil
}

func TestEngineDedupEscalationBatchingAndFailures(t *testing.T) {
	ctx := context.Background()
	alertRepo := newMemAlertRepo()
	teamID := uuid.New()

	var (
		mu       sync.Mutex
		received []map[string]any
		failMode atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			http.Error(w, "simulated webhook outage", http.StatusBadGateway)
			return
		}
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch := &domain.NotificationChannel{
		ID:          uuid.New(),
		TeamID:      teamID,
		Name:        "SOC Webhook",
		ChannelType: domain.ChannelTypeWebhook,
		ConfigEncrypted: map[string]any{
			"url":    srv.URL,
			"secret": "test-hmac-secret",
		},
		Enabled: true,
	}
	require.NoError(t, alertRepo.CreateChannel(ctx, ch))

	rule := &domain.AlertRule{
		ID:           uuid.New(),
		TeamID:       teamID,
		Name:         "High+ Global Alerts",
		Conditions:   domain.AlertRuleConditions{MinSeverity: domain.SeverityHigh},
		ChannelIDs:   []uuid.UUID{ch.ID},
		DeliveryMode: domain.DeliveryModeImmediate,
		Timezone:     "UTC",
		Enabled:      true,
	}
	require.NoError(t, alertRepo.CreateRule(ctx, rule))

	engine := notify.NewEngine(notify.EngineDeps{
		Alerts:         alertRepo,
		Registry:       channels.NewRegistry(srv.Client()),
		MaxRetries:     3,
		RetryBaseDelay: 5 * time.Millisecond,
	})

	candA := notify.AlertCandidate{
		EntityKey: "vuln:aaa",
		CVEID:     "CVE-2026-2001",
		Title:     "OpenSSL Memory Corruption",
		Severity:  domain.SeverityHigh,
		IsKEV:     false,
		Regions:   []string{"US"},
		Timestamp: time.Now().UTC(),
	}
	candB := notify.AlertCandidate{
		EntityKey: "vuln:bbb",
		CVEID:     "CVE-2026-2002",
		Title:     "Nginx HTTP/3 DoS",
		Severity:  domain.SeverityCritical,
		IsKEV:     false,
		Regions:   []string{"EU"},
		Timestamp: time.Now().UTC(),
	}

	// 1. Batching: 2 matching items in 1 cycle -> 1 HTTP webhook call with 2 items, 2 sent delivery rows.
	require.NoError(t, engine.EvaluateAndDispatchImmediate(ctx, []notify.AlertCandidate{candA, candB}, nil))
	mu.Lock()
	require.Len(t, received, 1)
	assert.Equal(t, float64(2), received[0]["item_count"])
	mu.Unlock()
	assert.Len(t, alertRepo.deliveries, 2)
	for _, d := range alertRepo.deliveries {
		assert.Equal(t, domain.DeliveryStatusSent, d.Status)
		assert.Equal(t, 1, d.AttemptCount)
		assert.NotNil(t, d.SentAt)
	}

	// 2. Duplicate suppression: re-evaluating identical candidates sends 0 additional notifications.
	require.NoError(t, engine.EvaluateAndDispatchImmediate(ctx, []notify.AlertCandidate{candA, candB}, nil))
	mu.Lock()
	assert.Len(t, received, 1, "duplicate alert must be suppressed")
	mu.Unlock()

	// 3. Severity escalation on candA (HIGH -> CRITICAL) triggers re-notification ONLY for candA!
	candAEscalated := candA
	candAEscalated.Severity = domain.SeverityCritical
	require.NoError(t, engine.EvaluateAndDispatchImmediate(ctx, []notify.AlertCandidate{candAEscalated, candB}, nil))
	mu.Lock()
	require.Len(t, received, 2, "severity escalation must re-notify")
	assert.Equal(t, float64(1), received[1]["item_count"])
	mu.Unlock()

	// 4. KEV addition on candB triggers re-notification!
	candBKEV := candB
	candBKEV.IsKEV = true
	require.NoError(t, engine.EvaluateAndDispatchImmediate(ctx, []notify.AlertCandidate{candBKEV}, nil))
	mu.Lock()
	require.Len(t, received, 3, "KEV addition must re-notify")
	mu.Unlock()

	// 5. Channel failure records status='failed', attempt_count=MaxRetries, and last_error!
	failMode.Store(true)
	candC := notify.AlertCandidate{
		EntityKey: "vuln:ccc",
		CVEID:     "CVE-2026-2003",
		Title:     "Firewall Auth Bypass",
		Severity:  domain.SeverityCritical,
		Timestamp: time.Now().UTC(),
	}
	require.NoError(t, engine.EvaluateAndDispatchImmediate(ctx, []notify.AlertCandidate{candC}, nil))
	lastDelivery := alertRepo.deliveries[len(alertRepo.deliveries)-1]
	assert.Equal(t, domain.DeliveryStatusFailed, lastDelivery.Status)
	assert.Equal(t, 3, lastDelivery.AttemptCount)
	assert.Contains(t, lastDelivery.LastError, "HTTP 502")
	assert.Nil(t, lastDelivery.SentAt)
}

func TestDigestSchedulerAggregationAndTimezone(t *testing.T) {
	ctx := context.Background()
	alertRepo := newMemAlertRepo()
	teamID := uuid.New()

	var (
		mu       sync.Mutex
		received []map[string]any
		events   []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events = append(events, r.Header.Get(channels.HeaderSECRAEvent))
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch := &domain.NotificationChannel{
		ID:              uuid.New(),
		TeamID:          teamID,
		Name:            "Digest Webhook",
		ChannelType:     domain.ChannelTypeWebhook,
		ConfigEncrypted: map[string]any{"url": srv.URL},
		Enabled:         true,
	}
	require.NoError(t, alertRepo.CreateChannel(ctx, ch))

	rule := &domain.AlertRule{
		ID:     uuid.New(),
		TeamID: teamID,
		Name:   "Daily Taipei Briefing",
		Conditions: domain.AlertRuleConditions{
			MinSeverity:   domain.SeverityMedium,
			IncludePreCVE: true,
		},
		ChannelIDs:   []uuid.UUID{ch.ID},
		DeliveryMode: domain.DeliveryModeDigest,
		DigestCron:   "0 9 * * *",
		Timezone:     "Asia/Taipei",
		Enabled:      true,
	}
	require.NoError(t, alertRepo.CreateRule(ctx, rule))

	now := time.Now().UTC()
	v1 := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-3001",
		Title:             "Critical RCE in Edge Gateway",
		CanonicalSeverity: domain.SeverityCritical,
		IsKEV:             true,
		Regions:           []string{"US"},
		SourceSlugs:       []string{"nvd"},
		PublishedAt:       &now,
		UpdatedAt:         now,
	}
	v2 := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-3002",
		Title:             "Medium XSS in Admin Portal",
		CanonicalSeverity: domain.SeverityMedium,
		IsKEV:             false,
		Regions:           []string{"EU"},
		SourceSlugs:       []string{"enisa-euvd"},
		PublishedAt:       &now,
		UpdatedAt:         now,
	}
	vLowSkipped := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-3003",
		Title:             "Low Info Leak",
		CanonicalSeverity: domain.SeverityLow,
		PublishedAt:       &now,
		UpdatedAt:         now,
	}
	preCVE := &domain.Advisory{
		ID:           uuid.New(),
		ExternalID:   "TVN-202604009",
		Region:       "TW",
		SourceSlug:   "twcert",
		Title:        "Zero-Day Pre-CVE Router Flaw",
		Severity:     domain.SeverityHigh,
		ReviewStatus: domain.ReviewStatusPublished,
		PublishedAt:  &now,
		UpdatedAt:    now,
	}

	engine := notify.NewEngine(notify.EngineDeps{
		Alerts:          alertRepo,
		Vulnerabilities: &stubVulnRepo{items: []*domain.Vulnerability{v1, v2, vLowSkipped}},
		Advisories:      &stubAdvRepo{items: []*domain.Advisory{preCVE}},
		Registry:        channels.NewRegistry(srv.Client()),
	})

	sched := notify.NewDigestScheduler(engine)
	require.NoError(t, sched.Start(ctx))
	defer sched.Stop()

	// Verify timezone-aware cron schedule registered with Asia/Taipei (UTC+8, 09:00 local).
	nextRun, ok := sched.NextRun(rule.ID)
	require.True(t, ok)
	taipeiLoc, err := time.LoadLocation("Asia/Taipei")
	require.NoError(t, err)
	nextLocal := nextRun.In(taipeiLoc)
	assert.Equal(t, 9, nextLocal.Hour())
	assert.Equal(t, 0, nextLocal.Minute())

	// Execute digest aggregation for the rule: expects 3 matching items (v1, v2, preCVE) batched in 1 message!
	windowEnd := now.Add(time.Minute)
	require.NoError(t, sched.RunDigestForRule(ctx, rule, now.Add(-time.Hour), windowEnd))

	mu.Lock()
	require.Len(t, received, 1)
	assert.Equal(t, "alert.digest", events[0])
	assert.Equal(t, true, received[0]["is_digest"])
	assert.Equal(t, float64(3), received[0]["item_count"])
	assert.Contains(t, received[0]["message"], "Asia/Taipei")
	mu.Unlock()

	// Re-running the exact same digest window is deduplicated!
	require.NoError(t, sched.RunDigestForRule(ctx, rule, now.Add(-time.Hour), windowEnd))
	mu.Lock()
	assert.Len(t, received, 1, "identical digest window should not double-send")
	mu.Unlock()

	// ValidateDigestSchedule checks.
	assert.NoError(t, notify.ValidateDigestSchedule("30 8 * * 1-5", "Asia/Tokyo"))
	assert.ErrorIs(t, notify.ValidateDigestSchedule("", "UTC"), domain.ErrInvalidInput)
	assert.ErrorIs(t, notify.ValidateDigestSchedule("not-a-cron", "UTC"), domain.ErrInvalidInput)
	assert.ErrorIs(t, notify.ValidateDigestSchedule("0 9 * * *", "Mars/Olympus"), domain.ErrInvalidInput)
}
