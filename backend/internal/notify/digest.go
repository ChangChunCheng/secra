package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

const defaultDigestLookback = 24 * time.Hour

// DigestScheduler executes timezone-aware scheduled digest AlertRules using robfig/cron/v3
// (CRON_TZ=<timezone> <digest_cron>), aggregating recent matching items into a single
// batched Digest notification per Notification Channel.
type DigestScheduler struct {
	engine  *Engine
	cron    *cron.Cron
	nowFunc func() time.Time

	mu       sync.Mutex
	started  bool
	runCtx   context.Context
	cancel   context.CancelFunc
	entryIDs map[uuid.UUID]cron.EntryID
	lastRun  map[uuid.UUID]time.Time
}

// NewDigestScheduler constructs a DigestScheduler backed by engine.
func NewDigestScheduler(engine *Engine) *DigestScheduler {
	return &DigestScheduler{
		engine:   engine,
		cron:     cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor))),
		nowFunc:  func() time.Time { return time.Now().UTC() },
		entryIDs: make(map[uuid.UUID]cron.EntryID),
		lastRun:  make(map[uuid.UUID]time.Time),
	}
}

// Start loads all enabled digest AlertRules from storage, registers their timezone-aware
// cron jobs, and begins executing scheduled digests until Stop is called or ctx is canceled.
func (s *DigestScheduler) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.runCtx = runCtx
	s.cancel = cancel
	s.started = true
	s.mu.Unlock()

	if err := s.SyncRules(ctx); err != nil {
		return err
	}
	s.cron.Start()
	return nil
}

// Stop halts scheduled digest execution and waits for any in-flight digest runs to finish.
func (s *DigestScheduler) Stop() context.Context {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.started = false
	s.mu.Unlock()
	return s.cron.Stop()
}

// SyncRules reloads all enabled digest AlertRules from storage and reconciles cron entries.
func (s *DigestScheduler) SyncRules(ctx context.Context) error {
	if s.engine == nil || s.engine.alerts == nil {
		return nil
	}
	rules, err := s.engine.alerts.ListEnabledRules(ctx, domain.DeliveryModeDigest)
	if err != nil {
		return fmt.Errorf("list enabled digest rules: %w", err)
	}

	activeIDs := make(map[uuid.UUID]struct{}, len(rules))
	var errs []error
	for _, r := range rules {
		if r == nil {
			continue
		}
		activeIDs[r.ID] = struct{}{}
		if err := s.ScheduleRule(r); err != nil {
			errs = append(errs, fmt.Errorf("schedule digest rule %s (%s): %w", r.ID, r.Name, err))
		}
	}

	s.mu.Lock()
	for ruleID, entryID := range s.entryIDs {
		if _, stillActive := activeIDs[ruleID]; !stillActive {
			s.cron.Remove(entryID)
			delete(s.entryIDs, ruleID)
			delete(s.lastRun, ruleID)
		}
	}
	s.mu.Unlock()

	return errors.Join(errs...)
}

// ScheduleRule registers or updates a single digest AlertRule in the cron scheduler
// honoring its IANA timezone (CRON_TZ=<tz> <digest_cron>).
// If the rule is disabled or not in digest mode, any existing schedule is removed.
func (s *DigestScheduler) ScheduleRule(rule *domain.AlertRule) error {
	if rule == nil || rule.ID == uuid.Nil {
		return nil
	}
	if !rule.Enabled || rule.DeliveryMode != domain.DeliveryModeDigest {
		s.UnscheduleRule(rule.ID)
		return nil
	}

	tz := strings.TrimSpace(rule.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	if err := ValidateDigestSchedule(rule.DigestCron, tz); err != nil {
		return err
	}

	spec := fmt.Sprintf("CRON_TZ=%s %s", tz, strings.TrimSpace(rule.DigestCron))
	ruleID := rule.ID
	teamID := rule.TeamID

	s.mu.Lock()
	defer s.mu.Unlock()

	if prev, ok := s.entryIDs[ruleID]; ok {
		s.cron.Remove(prev)
		delete(s.entryIDs, ruleID)
	}

	entryID, err := s.cron.AddFunc(spec, func() {
		s.executeScheduledRule(teamID, ruleID)
	})
	if err != nil {
		return fmt.Errorf("add cron entry for rule %s: %w", ruleID, err)
	}
	s.entryIDs[ruleID] = entryID
	return nil
}

// UnscheduleRule removes any active digest cron job for ruleID.
func (s *DigestScheduler) UnscheduleRule(ruleID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entryID, ok := s.entryIDs[ruleID]; ok {
		s.cron.Remove(entryID)
		delete(s.entryIDs, ruleID)
	}
	delete(s.lastRun, ruleID)
}

// NextRun returns the next scheduled execution time (in the rule's configured timezone)
// for a registered digest AlertRule.
func (s *DigestScheduler) NextRun(ruleID uuid.UUID) (time.Time, bool) {
	s.mu.Lock()
	entryID, ok := s.entryIDs[ruleID]
	s.mu.Unlock()
	if !ok {
		return time.Time{}, false
	}
	entry := s.cron.Entry(entryID)
	if entry.ID == 0 {
		return time.Time{}, false
	}
	return entry.Next, true
}

func (s *DigestScheduler) executeScheduledRule(teamID, ruleID uuid.UUID) {
	s.mu.Lock()
	ctx := s.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	until := s.nowFunc()
	since, ok := s.lastRun[ruleID]
	if !ok || since.IsZero() || !since.Before(until) {
		since = until.Add(-defaultDigestLookback)
	}
	s.mu.Unlock()

	rule, err := s.engine.alerts.GetRuleByID(ctx, teamID, ruleID)
	if err != nil {
		s.engine.logger.Warn("failed loading digest rule for scheduled run", "rule_id", ruleID, "error", err)
		return
	}
	if !rule.Enabled || rule.DeliveryMode != domain.DeliveryModeDigest {
		s.UnscheduleRule(ruleID)
		return
	}

	if err := s.RunDigestForRule(ctx, rule, since, until); err != nil {
		s.engine.logger.Warn("scheduled digest run failed", "rule_id", ruleID, "error", err)
		return
	}

	s.mu.Lock()
	s.lastRun[ruleID] = until
	s.mu.Unlock()
}

// RunDigestForRule queries matching Vulnerabilities (and Pre-CVE Advisories if enabled)
// within [since, until], batches all matching items into a single Digest AlertPayload,
// dispatches to every enabled Notification Channel on the rule, and logs delivery status.
func (s *DigestScheduler) RunDigestForRule(ctx context.Context, rule *domain.AlertRule, since, until time.Time) error {
	if s.engine == nil || s.engine.alerts == nil || rule == nil || !rule.Enabled || len(rule.ChannelIDs) == 0 {
		return nil
	}

	if until.IsZero() {
		until = s.nowFunc()
	}
	if since.IsZero() {
		since = until.Add(-defaultDigestLookback)
	}

	tz := strings.TrimSpace(rule.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.UTC
	}

	candidates, err := s.collectDigestCandidates(ctx, rule, since, until)
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return nil
	}

	sortCandidates(candidates)

	itemKeys := make([]string, 0, len(candidates))
	items := make([]channels.AlertItem, 0, len(candidates))
	for _, c := range candidates {
		itemKeys = append(itemKeys, c.EntityKey)
		items = append(items, c.ToAlertItem())
	}

	chList, err := s.engine.alerts.ListChannelsByIDs(ctx, rule.ChannelIDs)
	if err != nil {
		return fmt.Errorf("load channels for digest rule %s: %w", rule.ID, err)
	}
	if len(chList) == 0 {
		return nil
	}

	teamName := s.engine.resolveTeamName(ctx, rule.TeamID, map[uuid.UUID]string{})
	dedupKey := ComputeDigestDedupKey(rule.ID, until, itemKeys)
	summary := fmt.Sprintf("Digest (%s): %d items (%s - %s)",
		tz,
		len(items),
		since.In(loc).Format("2006-01-02 15:04"),
		until.In(loc).Format("2006-01-02 15:04 MST"),
	)

	var errs []error
	for _, ch := range chList {
		if ch == nil || !ch.Enabled || ch.TeamID != rule.TeamID {
			continue
		}
		notifier, err := s.engine.registry.Get(ch.ChannelType)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		deliv := &domain.AlertDelivery{
			AlertRuleID:    rule.ID,
			ChannelID:      ch.ID,
			DedupKey:       dedupKey,
			Status:         domain.DeliveryStatusPending,
			AttemptCount:   0,
			LastError:      "",
			PayloadSummary: truncateSummary(summary, 250),
		}
		created, err := s.engine.alerts.CreateDelivery(ctx, deliv)
		if err != nil {
			errs = append(errs, fmt.Errorf("create digest delivery record: %w", err))
			continue
		}
		if !created {
			continue
		}

		payload := channels.AlertPayload{
			DeliveryID:  deliv.ID.String(),
			TeamID:      rule.TeamID.String(),
			TeamName:    teamName,
			RuleID:      rule.ID.String(),
			RuleName:    rule.Name,
			IsDigest:    true,
			IsTest:      false,
			Message:     summary,
			Items:       items,
			GeneratedAt: until.In(loc),
		}

		attempts, sendErr := s.engine.sendWithRetry(ctx, notifier, ch.ConfigEncrypted, payload)
		now := time.Now().UTC()
		status := domain.DeliveryStatusSent
		lastErr := ""
		var sentAt *time.Time = &now
		if sendErr != nil {
			status = domain.DeliveryStatusFailed
			lastErr = truncateSummary(sendErr.Error(), 1000)
			sentAt = nil
		}

		if err := s.engine.alerts.UpdateDeliveryStatus(ctx, deliv.ID, status, attempts, lastErr, sentAt); err != nil {
			errs = append(errs, fmt.Errorf("update digest delivery %s status: %w", deliv.ID, err))
		}
	}

	return errors.Join(errs...)
}

func (s *DigestScheduler) collectDigestCandidates(ctx context.Context, rule *domain.AlertRule, since, until time.Time) ([]AlertCandidate, error) {
	var matched []AlertCandidate

	// 1. Collect matching Vulnerabilities published in [since, until].
	if s.engine.vulnerabilities != nil {
		var isKEV *bool
		if rule.Conditions.KEVOnly {
			v := true
			isKEV = &v
		}
		teamID := rule.TeamID
		page := 1
		for {
			vulns, total, err := s.engine.vulnerabilities.Search(ctx, domain.VulnerabilityFilter{
				IsKEV:           isKEV,
				Regions:         rule.Conditions.Regions,
				SourceSlugs:     rule.Conditions.SourceSlugs,
				PublishedAfter:  &since,
				PublishedBefore: &until,
				TeamID:          &teamID,
				OnlyExposed:     rule.Conditions.MatchTeamAssets,
				Page:            domain.PageRequest{Page: page, PageSize: domain.MaxPageSize},
			})
			if err != nil {
				return nil, fmt.Errorf("search vulnerabilities for digest rule %s: %w", rule.ID, err)
			}
			for _, v := range vulns {
				cand, err := s.engine.buildVulnerabilityCandidate(ctx, v, nil, "")
				if err != nil {
					return nil, err
				}
				cand = s.engine.hydrateTeamExposure(ctx, rule.TeamID, cand)
				if MatchesRule(rule, cand) {
					matched = append(matched, cand)
				}
			}
			if len(vulns) == 0 || int64(page*domain.MaxPageSize) >= total {
				break
			}
			page++
		}
	}

	// 2. Collect matching Pre-CVE Advisories published in [since, until] when enabled.
	if rule.Conditions.IncludePreCVE && s.engine.advisories != nil {
		hasCVE := false
		page := 1
		for {
			advs, total, err := s.engine.advisories.List(ctx, domain.AdvisoryFilter{
				ReviewStatus:    domain.ReviewStatusPublished,
				HasCVE:          &hasCVE,
				PublishedAfter:  &since,
				PublishedBefore: &until,
				Page:            domain.PageRequest{Page: page, PageSize: domain.MaxPageSize},
			})
			if err != nil {
				return nil, fmt.Errorf("list pre-cve advisories for digest rule %s: %w", rule.ID, err)
			}
			for _, adv := range advs {
				pkgs, _ := s.engine.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
				cand := s.engine.buildPreCVEAdvisoryCandidate(adv, extractFixedVersion(pkgs))
				cand = s.engine.hydrateTeamExposure(ctx, rule.TeamID, cand)
				if MatchesRule(rule, cand) {
					matched = append(matched, cand)
				}
			}
			if len(advs) == 0 || int64(page*domain.MaxPageSize) >= total {
				break
			}
			page++
		}
	}

	return matched, nil
}
