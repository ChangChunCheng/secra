package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

const (
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 200 * time.Millisecond
)

// EngineDeps wires repositories, channel registry, and retry configuration for the Alert Engine.
type EngineDeps struct {
	Alerts          domain.AlertRepository
	Teams           domain.TeamRepository
	Advisories      domain.AdvisoryRepository
	Vulnerabilities domain.VulnerabilityRepository
	Exposures       domain.ExposureRepository
	Assets          domain.AssetRepository
	Registry        *channels.Registry
	BaseURL         string
	MaxRetries      int
	RetryBaseDelay  time.Duration
	Logger          *slog.Logger
}

// Engine evaluates Team AlertRules, deduplicates deliveries via alert_deliveries,
// batches matching items per (rule, channel) to prevent alert storms, and dispatches
// notifications across all configured Notification Channels with retries.
type Engine struct {
	alerts          domain.AlertRepository
	teams           domain.TeamRepository
	advisories      domain.AdvisoryRepository
	vulnerabilities domain.VulnerabilityRepository
	exposures       domain.ExposureRepository
	assets          domain.AssetRepository
	registry        *channels.Registry
	baseURL         string
	maxRetries      int
	retryBaseDelay  time.Duration
	logger          *slog.Logger
}

// NewEngine constructs a Rule-Driven Alert Engine.
func NewEngine(deps EngineDeps) *Engine {
	reg := deps.Registry
	if reg == nil {
		reg = channels.NewRegistry(nil)
	}
	maxRetries := deps.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxRetries
	}
	baseDelay := deps.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Engine{
		alerts:          deps.Alerts,
		teams:           deps.Teams,
		advisories:      deps.Advisories,
		vulnerabilities: deps.Vulnerabilities,
		exposures:       deps.Exposures,
		assets:          deps.Assets,
		registry:        reg,
		baseURL:         strings.TrimRight(strings.TrimSpace(deps.BaseURL), "/"),
		maxRetries:      maxRetries,
		retryBaseDelay:  baseDelay,
		logger:          logger,
	}
}

// Registry returns the Engine's Notification Channel registry.
func (e *Engine) Registry() *channels.Registry {
	return e.registry
}

// RegisterEventHandlers subscribes the Alert Engine to canonical in-process domain events
// (EventAdvisoryPublished and EventVulnerabilityUpdated).
// For team asset exposure alerts, pass engine.ProcessExposures to matching.Engine.SetOnExposuresDetected.
func (e *Engine) RegisterEventHandlers(bus domain.EventBus) {
	if bus == nil {
		return
	}
	bus.Subscribe(domain.EventAdvisoryPublished, func(ctx context.Context, event domain.DomainEvent) error {
		ev, ok := event.(domain.AdvisoryPublishedEvent)
		if !ok || ev.AdvisoryID == uuid.Nil {
			return nil
		}
		return e.ProcessAdvisory(ctx, ev.AdvisoryID)
	})
	bus.Subscribe(domain.EventVulnerabilityUpdated, func(ctx context.Context, event domain.DomainEvent) error {
		ev, ok := event.(domain.VulnerabilityUpdatedEvent)
		if !ok || ev.VulnerabilityID == uuid.Nil {
			return nil
		}
		return e.ProcessVulnerability(ctx, ev.VulnerabilityID)
	})
}

// ProcessAdvisory evaluates all enabled immediate AlertRules against a newly published or updated Advisory
// (handling both CVE-linked Vulnerabilities and Pre-CVE Advisories).
func (e *Engine) ProcessAdvisory(ctx context.Context, advisoryID uuid.UUID) error {
	if advisoryID == uuid.Nil || e.advisories == nil || e.alerts == nil {
		return nil
	}

	adv, err := e.advisories.GetByID(ctx, advisoryID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("load advisory %s: %w", advisoryID, err)
	}
	if adv.ReviewStatus != domain.ReviewStatusPublished {
		return nil
	}

	pkgs, err := e.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
	if err != nil {
		return fmt.Errorf("list affected packages for advisory %s: %w", adv.ID, err)
	}
	fixedVer := extractFixedVersion(pkgs)

	var candidates []AlertCandidate
	if len(adv.CVEIDs) > 0 && e.vulnerabilities != nil {
		seenVulns := make(map[uuid.UUID]struct{}, len(adv.CVEIDs))
		for _, cveID := range adv.CVEIDs {
			vuln, err := e.vulnerabilities.GetByCVEID(ctx, cveID)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					continue
				}
				return fmt.Errorf("load vulnerability %s: %w", cveID, err)
			}
			if _, dup := seenVulns[vuln.ID]; dup {
				continue
			}
			seenVulns[vuln.ID] = struct{}{}

			cand, err := e.buildVulnerabilityCandidate(ctx, vuln, adv, fixedVer)
			if err != nil {
				return err
			}
			candidates = append(candidates, cand)
		}
	}

	if len(candidates) == 0 {
		candidates = append(candidates, e.buildPreCVEAdvisoryCandidate(adv, fixedVer))
	}

	return e.EvaluateAndDispatchImmediate(ctx, candidates, nil)
}

// ProcessVulnerability evaluates all enabled immediate AlertRules against a canonical Vulnerability
// (e.g., after Canonical Score escalation, CISA KEV addition, or new fixed version availability).
func (e *Engine) ProcessVulnerability(ctx context.Context, vulnID uuid.UUID) error {
	if vulnID == uuid.Nil || e.vulnerabilities == nil || e.alerts == nil {
		return nil
	}

	vuln, err := e.vulnerabilities.GetByID(ctx, vulnID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("load vulnerability %s: %w", vulnID, err)
	}

	cand, err := e.buildVulnerabilityCandidate(ctx, vuln, nil, "")
	if err != nil {
		return err
	}
	return e.EvaluateAndDispatchImmediate(ctx, []AlertCandidate{cand}, nil)
}

// ProcessExposures evaluates all enabled immediate AlertRules for teams with newly detected Exposures.
// Its signature directly satisfies matching.ExposuresDetectedCallback.
func (e *Engine) ProcessExposures(ctx context.Context, exposures []*domain.Exposure) error {
	if len(exposures) == 0 || e.alerts == nil {
		return nil
	}

	type teamEntityKey struct {
		teamID    uuid.UUID
		entityKey string
	}
	type groupedExposure struct {
		teamID          uuid.UUID
		vulnerabilityID *uuid.UUID
		advisoryID      *uuid.UUID
		bestConfidence  domain.MatchConfidence
		assetIDs        []uuid.UUID
		assetIDSet      map[uuid.UUID]struct{}
	}

	groups := make(map[teamEntityKey]*groupedExposure)
	teamScope := make(map[uuid.UUID]bool)

	for _, exp := range exposures {
		if exp == nil || exp.TeamID == uuid.Nil {
			continue
		}
		var eKey string
		if exp.VulnerabilityID != nil && *exp.VulnerabilityID != uuid.Nil {
			eKey = "vuln:" + exp.VulnerabilityID.String()
		} else if exp.AdvisoryID != nil && *exp.AdvisoryID != uuid.Nil {
			eKey = "advisory:" + exp.AdvisoryID.String()
		} else {
			continue
		}

		teamScope[exp.TeamID] = true
		k := teamEntityKey{teamID: exp.TeamID, entityKey: eKey}
		g, ok := groups[k]
		if !ok {
			g = &groupedExposure{
				teamID:          exp.TeamID,
				vulnerabilityID: exp.VulnerabilityID,
				advisoryID:      exp.AdvisoryID,
				bestConfidence:  exp.MatchConfidence,
				assetIDSet:      make(map[uuid.UUID]struct{}),
			}
			groups[k] = g
		}
		if matchConfidenceRank(exp.MatchConfidence) > matchConfidenceRank(g.bestConfidence) {
			g.bestConfidence = exp.MatchConfidence
		}
		if exp.AssetID != uuid.Nil {
			if _, seen := g.assetIDSet[exp.AssetID]; !seen {
				g.assetIDSet[exp.AssetID] = struct{}{}
				g.assetIDs = append(g.assetIDs, exp.AssetID)
			}
		}
	}

	if len(groups) == 0 {
		return nil
	}

	// Build team-scoped candidates.
	candidates := make([]AlertCandidate, 0, len(groups))
	for _, g := range groups {
		var cand AlertCandidate
		var err error
		if g.vulnerabilityID != nil && *g.vulnerabilityID != uuid.Nil && e.vulnerabilities != nil {
			vuln, getErr := e.vulnerabilities.GetByID(ctx, *g.vulnerabilityID)
			if getErr != nil {
				if errors.Is(getErr, domain.ErrNotFound) {
					continue
				}
				return fmt.Errorf("load vulnerability %s for exposure alert: %w", *g.vulnerabilityID, getErr)
			}
			cand, err = e.buildVulnerabilityCandidate(ctx, vuln, nil, "")
			if err != nil {
				return err
			}
		} else if g.advisoryID != nil && *g.advisoryID != uuid.Nil && e.advisories != nil {
			adv, getErr := e.advisories.GetByID(ctx, *g.advisoryID)
			if getErr != nil {
				if errors.Is(getErr, domain.ErrNotFound) {
					continue
				}
				return fmt.Errorf("load advisory %s for exposure alert: %w", *g.advisoryID, getErr)
			}
			if adv.ReviewStatus != domain.ReviewStatusPublished {
				continue
			}
			pkgs, _ := e.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
			cand = e.buildPreCVEAdvisoryCandidate(adv, extractFixedVersion(pkgs))
		} else {
			continue
		}

		tid := g.teamID
		cand.TeamID = &tid
		cand.TeamMatched = true
		cand.BestMatchConfidence = g.bestConfidence
		cand.MatchedAssetNames = e.resolveAssetNames(ctx, g.teamID, g.assetIDs)
		candidates = append(candidates, cand)
	}

	if len(candidates) == 0 {
		return nil
	}
	return e.EvaluateAndDispatchImmediate(ctx, candidates, teamScope)
}

// EvaluateAndDispatchImmediate evaluates all enabled immediate rules against candidates,
// deduplicates via alert_deliveries, batches newly triggered items per (rule, channel),
// and dispatches each batch with retries.
func (e *Engine) EvaluateAndDispatchImmediate(ctx context.Context, candidates []AlertCandidate, teamScope map[uuid.UUID]bool) error {
	if len(candidates) == 0 || e.alerts == nil {
		return nil
	}

	rules, err := e.alerts.ListEnabledRules(ctx, domain.DeliveryModeImmediate)
	if err != nil {
		return fmt.Errorf("list enabled immediate alert rules: %w", err)
	}
	if len(rules) == 0 {
		return nil
	}

	teamNames := make(map[uuid.UUID]string)
	var dispatchErrs []error

	for _, rule := range rules {
		if rule == nil || !rule.Enabled || len(rule.ChannelIDs) == 0 {
			continue
		}
		if len(teamScope) > 0 && !teamScope[rule.TeamID] {
			continue
		}

		matched := make([]AlertCandidate, 0, len(candidates))
		for _, baseCand := range candidates {
			// If candidate is already pinned to a different team, skip.
			if baseCand.TeamID != nil && *baseCand.TeamID != uuid.Nil && *baseCand.TeamID != rule.TeamID {
				continue
			}
			teamCand := baseCand
			if !teamCand.TeamMatched {
				teamCand = e.hydrateTeamExposure(ctx, rule.TeamID, teamCand)
			}
			if MatchesRule(rule, teamCand) {
				matched = append(matched, teamCand)
			}
		}

		if len(matched) == 0 {
			continue
		}

		sortCandidates(matched)
		teamName := e.resolveTeamName(ctx, rule.TeamID, teamNames)
		if err := e.dispatchRuleBatch(ctx, rule, teamName, matched); err != nil {
			dispatchErrs = append(dispatchErrs, err)
		}
	}

	return errors.Join(dispatchErrs...)
}

// TestChannel sends a clean connectivity test notification to a single NotificationChannel.
func (e *Engine) TestChannel(ctx context.Context, channel *domain.NotificationChannel, customMessage string) error {
	if channel == nil {
		return fmt.Errorf("%w: notification channel is required", domain.ErrInvalidInput)
	}
	notifier, err := e.registry.Get(channel.ChannelType)
	if err != nil {
		return err
	}

	teamName := ""
	if e.teams != nil && channel.TeamID != uuid.Nil {
		if t, err := e.teams.GetByID(ctx, channel.TeamID); err == nil && t != nil {
			teamName = t.Name
		}
	}

	msg := strings.TrimSpace(customMessage)
	if msg == "" {
		msg = fmt.Sprintf("Test notification from SECRA v2 for channel %q (%s).", channel.Name, channel.ChannelType)
	}

	now := time.Now().UTC()
	score := 0.0
	payload := channels.AlertPayload{
		DeliveryID:  uuid.NewString(),
		TeamID:      channel.TeamID.String(),
		TeamName:    teamName,
		RuleName:    "Channel Connectivity Test",
		IsTest:      true,
		Message:     msg,
		GeneratedAt: now,
		Items: []channels.AlertItem{
			{
				ExternalID: "SECRA-TEST",
				Title:      fmt.Sprintf("Connectivity verification for %s", channel.Name),
				Severity:   domain.SeverityInfo,
				CVSSScore:  &score,
				IsKEV:      false,
				Region:     "GLOBAL",
				SourceSlug: "secra",
				Summary:    msg,
				LinkURL:    e.baseURL,
				Timestamp:  now,
			},
		},
	}

	return notifier.Send(ctx, channel.ConfigEncrypted, payload)
}

func (e *Engine) dispatchRuleBatch(ctx context.Context, rule *domain.AlertRule, teamName string, matched []AlertCandidate) error {
	chList, err := e.alerts.ListChannelsByIDs(ctx, rule.ChannelIDs)
	if err != nil {
		return fmt.Errorf("load channels for rule %s: %w", rule.ID, err)
	}
	if len(chList) == 0 {
		return nil
	}

	var errs []error
	for _, ch := range chList {
		if ch == nil || !ch.Enabled || ch.TeamID != rule.TeamID {
			continue
		}

		notifier, err := e.registry.Get(ch.ChannelType)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		// Deduplicate per (rule, channel, candidate_dedup_key) and collect all newly created records into 1 batch.
		var pendingDeliveries []*domain.AlertDelivery
		var itemsToSend []channels.AlertItem

		for _, cand := range matched {
			dedupKey := ComputeDedupKey(rule.ID, cand.EntityKey, cand.Severity, cand.IsKEV, cand.HasFixedVersion)
			summary := fmt.Sprintf("[%s] %s", cand.Severity, firstNonEmpty(cand.CVEID, cand.ExternalID, cand.Title))
			deliv := &domain.AlertDelivery{
				AlertRuleID:    rule.ID,
				ChannelID:      ch.ID,
				DedupKey:       dedupKey,
				Status:         domain.DeliveryStatusPending,
				AttemptCount:   0,
				LastError:      "",
				PayloadSummary: truncateSummary(summary, 250),
			}
			created, err := e.alerts.CreateDelivery(ctx, deliv)
			if err != nil {
				errs = append(errs, fmt.Errorf("create delivery record for rule %s channel %s: %w", rule.ID, ch.ID, err))
				continue
			}
			if !created {
				// Duplicate suppressed cleanly by UNIQUE(alert_rule_id, channel_id, dedup_key).
				continue
			}
			pendingDeliveries = append(pendingDeliveries, deliv)
			itemsToSend = append(itemsToSend, cand.ToAlertItem())
		}

		if len(itemsToSend) == 0 {
			continue
		}

		payload := channels.AlertPayload{
			DeliveryID:  pendingDeliveries[0].ID.String(),
			TeamID:      rule.TeamID.String(),
			TeamName:    teamName,
			RuleID:      rule.ID.String(),
			RuleName:    rule.Name,
			IsDigest:    false,
			IsTest:      false,
			Items:       itemsToSend,
			GeneratedAt: time.Now().UTC(),
		}

		attempts, sendErr := e.sendWithRetry(ctx, notifier, ch.ConfigEncrypted, payload)
		now := time.Now().UTC()
		status := domain.DeliveryStatusSent
		lastErr := ""
		var sentAt *time.Time = &now
		if sendErr != nil {
			status = domain.DeliveryStatusFailed
			lastErr = truncateSummary(sendErr.Error(), 1000)
			sentAt = nil
			e.logger.Warn("alert delivery failed",
				"rule_id", rule.ID,
				"channel_id", ch.ID,
				"channel_type", ch.ChannelType,
				"attempts", attempts,
				"error", sendErr,
			)
		}

		for _, deliv := range pendingDeliveries {
			if err := e.alerts.UpdateDeliveryStatus(ctx, deliv.ID, status, attempts, lastErr, sentAt); err != nil {
				errs = append(errs, fmt.Errorf("update delivery %s status: %w", deliv.ID, err))
			}
		}
	}

	return errors.Join(errs...)
}

func (e *Engine) sendWithRetry(ctx context.Context, notifier channels.Notifier, cfg map[string]any, payload channels.AlertPayload) (int, error) {
	var lastErr error
	attempts := 0
	for attempt := 1; attempt <= e.maxRetries; attempt++ {
		attempts = attempt
		err := notifier.Send(ctx, cfg, payload)
		if err == nil {
			return attempts, nil
		}
		lastErr = err
		// Do not retry deterministic configuration / invalid-input errors.
		if errors.Is(err, domain.ErrInvalidInput) {
			break
		}
		if attempt < e.maxRetries {
			delay := e.retryBaseDelay * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return attempts, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return attempts, lastErr
}

func (e *Engine) buildVulnerabilityCandidate(
	ctx context.Context,
	vuln *domain.Vulnerability,
	hintAdv *domain.Advisory,
	hintFixedVersion string,
) (AlertCandidate, error) {
	vid := vuln.ID
	regions := append([]string(nil), vuln.Regions...)
	sources := append([]string(nil), vuln.SourceSlugs...)
	remediation := ""
	externalID := ""
	linkURL := e.buildVulnerabilityURL(vuln.CVEID)
	fixedVer := strings.TrimSpace(hintFixedVersion)

	if hintAdv != nil {
		if hintAdv.Region != "" && !containsFold(regions, hintAdv.Region) {
			regions = append(regions, hintAdv.Region)
		}
		if hintAdv.SourceSlug != "" && !containsFold(sources, hintAdv.SourceSlug) {
			sources = append(sources, hintAdv.SourceSlug)
		}
		if remediation == "" {
			remediation = hintAdv.Remediation
		}
		externalID = hintAdv.ExternalID
		if linkURL == "" {
			linkURL = hintAdv.SourceURL
		}
	}

	if e.advisories != nil {
		if fixedVer == "" {
			if pkgs, err := e.advisories.ListAffectedPackagesByVulnerabilityID(ctx, vuln.ID); err == nil {
				fixedVer = extractFixedVersion(pkgs)
			}
		}
		if remediation == "" || len(regions) == 0 || len(sources) == 0 || linkURL == "" {
			if advs, err := e.advisories.ListByVulnerabilityID(ctx, vuln.ID); err == nil {
				for _, a := range advs {
					if a == nil || a.ReviewStatus != domain.ReviewStatusPublished {
						continue
					}
					if a.Region != "" && !containsFold(regions, a.Region) {
						regions = append(regions, a.Region)
					}
					if a.SourceSlug != "" && !containsFold(sources, a.SourceSlug) {
						sources = append(sources, a.SourceSlug)
					}
					if remediation == "" && a.Remediation != "" {
						remediation = a.Remediation
					}
					if externalID == "" && a.ExternalID != "" {
						externalID = a.ExternalID
					}
					if linkURL == "" && a.SourceURL != "" {
						linkURL = a.SourceURL
					}
				}
			}
		}
	}

	if remediation == "" && vuln.KEVRequiredAction != "" {
		remediation = vuln.KEVRequiredAction
	}

	ts := vuln.UpdatedAt
	if vuln.PublishedAt != nil && !vuln.PublishedAt.IsZero() {
		ts = *vuln.PublishedAt
	}

	title := strings.TrimSpace(vuln.Title)
	if title == "" && hintAdv != nil {
		title = hintAdv.Title
	}
	if title == "" {
		title = vuln.CVEID
	}
	summary := strings.TrimSpace(vuln.Summary)
	if summary == "" && hintAdv != nil {
		summary = hintAdv.Summary
	}

	return AlertCandidate{
		EntityKey:       "vuln:" + vuln.ID.String(),
		VulnerabilityID: &vid,
		CVEID:           vuln.CVEID,
		ExternalID:      externalID,
		Title:           title,
		Summary:         summary,
		Remediation:     remediation,
		Severity:        vuln.CanonicalSeverity,
		CVSSScore:       vuln.CanonicalCVSSScore,
		IsKEV:           vuln.IsKEV,
		IsPreCVE:        false,
		HasFixedVersion: fixedVer != "",
		FixedVersion:    fixedVer,
		Regions:         regions,
		SourceSlugs:     sources,
		LinkURL:         linkURL,
		Timestamp:       ts,
	}, nil
}

func (e *Engine) buildPreCVEAdvisoryCandidate(adv *domain.Advisory, fixedVer string) AlertCandidate {
	aid := adv.ID
	var regions []string
	if adv.Region != "" {
		regions = []string{adv.Region}
	}
	var sources []string
	if adv.SourceSlug != "" {
		sources = []string{adv.SourceSlug}
	}

	ts := adv.UpdatedAt
	if adv.PublishedAt != nil && !adv.PublishedAt.IsZero() {
		ts = *adv.PublishedAt
	}

	linkURL := e.buildAdvisoryURL(adv.ID)
	if linkURL == "" {
		linkURL = adv.SourceURL
	}

	return AlertCandidate{
		EntityKey:       "advisory:" + adv.ID.String(),
		AdvisoryID:      &aid,
		ExternalID:      adv.ExternalID,
		Title:           adv.Title,
		Summary:         adv.Summary,
		Remediation:     adv.Remediation,
		Severity:        adv.Severity,
		CVSSScore:       adv.CVSSScore,
		IsKEV:           false,
		IsPreCVE:        true,
		HasFixedVersion: strings.TrimSpace(fixedVer) != "",
		FixedVersion:    strings.TrimSpace(fixedVer),
		Regions:         regions,
		SourceSlugs:     sources,
		LinkURL:         linkURL,
		Timestamp:       ts,
	}
}

func (e *Engine) hydrateTeamExposure(ctx context.Context, teamID uuid.UUID, cand AlertCandidate) AlertCandidate {
	if e.exposures == nil || teamID == uuid.Nil {
		return cand
	}

	var views []*domain.ExposureView
	if cand.VulnerabilityID != nil && *cand.VulnerabilityID != uuid.Nil {
		list, err := e.exposures.ListByVulnerabilityAndTeam(ctx, teamID, *cand.VulnerabilityID)
		if err == nil {
			views = list
		}
	} else if cand.AdvisoryID != nil && *cand.AdvisoryID != uuid.Nil {
		list, _, err := e.exposures.List(ctx, domain.ExposureFilter{
			TeamID: teamID,
			Page:   domain.PageRequest{Page: 1, PageSize: domain.MaxPageSize},
		})
		if err == nil {
			for _, v := range list {
				if v != nil && v.AdvisoryID != nil && *v.AdvisoryID == *cand.AdvisoryID && v.VulnerabilityID == nil {
					views = append(views, v)
				}
			}
		}
	}

	if len(views) == 0 {
		return cand
	}

	tid := teamID
	cand.TeamID = &tid
	cand.TeamMatched = true
	seenNames := make(map[string]struct{}, len(views))
	names := make([]string, 0, len(views))
	for _, v := range views {
		if matchConfidenceRank(v.MatchConfidence) > matchConfidenceRank(cand.BestMatchConfidence) {
			cand.BestMatchConfidence = v.MatchConfidence
		}
		label := strings.TrimSpace(v.AssetName)
		if label != "" && strings.TrimSpace(v.AssetVersion) != "" {
			label = fmt.Sprintf("%s (%s)", label, strings.TrimSpace(v.AssetVersion))
		}
		if label != "" {
			if _, ok := seenNames[label]; !ok {
				seenNames[label] = struct{}{}
				names = append(names, label)
			}
		}
	}
	sort.Strings(names)
	cand.MatchedAssetNames = names
	return cand
}

func (e *Engine) resolveAssetNames(ctx context.Context, teamID uuid.UUID, assetIDs []uuid.UUID) []string {
	if e.assets == nil || len(assetIDs) == 0 {
		return nil
	}
	names := make([]string, 0, len(assetIDs))
	for _, aid := range assetIDs {
		asset, err := e.assets.GetByID(ctx, teamID, aid)
		if err != nil || asset == nil {
			continue
		}
		label := strings.TrimSpace(asset.Name)
		if label != "" && strings.TrimSpace(asset.Version) != "" {
			label = fmt.Sprintf("%s (%s)", label, strings.TrimSpace(asset.Version))
		}
		if label != "" {
			names = append(names, label)
		}
	}
	sort.Strings(names)
	return names
}

func (e *Engine) resolveTeamName(ctx context.Context, teamID uuid.UUID, cache map[uuid.UUID]string) string {
	if name, ok := cache[teamID]; ok {
		return name
	}
	name := ""
	if e.teams != nil {
		if t, err := e.teams.GetByID(ctx, teamID); err == nil && t != nil {
			name = t.Name
		}
	}
	cache[teamID] = name
	return name
}

func (e *Engine) buildVulnerabilityURL(cveID string) string {
	if e.baseURL == "" || strings.TrimSpace(cveID) == "" {
		return ""
	}
	return fmt.Sprintf("%s/vulnerabilities/%s", e.baseURL, strings.TrimSpace(cveID))
}

func (e *Engine) buildAdvisoryURL(advisoryID uuid.UUID) string {
	if e.baseURL == "" || advisoryID == uuid.Nil {
		return ""
	}
	return fmt.Sprintf("%s/advisories/%s", e.baseURL, advisoryID.String())
}

func extractFixedVersion(pkgs []*domain.AffectedPackage) string {
	versions := make([]string, 0, len(pkgs))
	seen := make(map[string]struct{})
	for _, p := range pkgs {
		if p == nil {
			continue
		}
		fv := strings.TrimSpace(p.FixedVersion)
		if fv == "" {
			continue
		}
		if _, ok := seen[fv]; !ok {
			seen[fv] = struct{}{}
			versions = append(versions, fv)
		}
	}
	if len(versions) == 0 {
		return ""
	}
	sort.Strings(versions)
	return strings.Join(versions, ", ")
}

func sortCandidates(cands []AlertCandidate) {
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.IsKEV != b.IsKEV {
			return a.IsKEV
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.After(b.Timestamp)
		}
		return a.EntityKey < b.EntityKey
	})
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func truncateSummary(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}
