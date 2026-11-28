package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

// RedactedSecretPlaceholder masks secret configuration fields on read responses.
const RedactedSecretPlaceholder = "********"

// AlertServiceDeps wires repositories, audit logging, and the Alert Engine/Digest Scheduler.
type AlertServiceDeps struct {
	Alerts    domain.AlertRepository
	Teams     domain.TeamRepository
	AuditLogs domain.AuditLogRepository
	Engine    *notify.Engine
	Scheduler *notify.DigestScheduler
}

// CreateNotificationChannelInput captures fields to create a Team NotificationChannel.
type CreateNotificationChannelInput struct {
	TeamID      uuid.UUID
	Name        string
	ChannelType domain.ChannelType
	Config      map[string]any
	Enabled     bool
}

// UpdateNotificationChannelInput captures partial updates on a Team NotificationChannel.
type UpdateNotificationChannelInput struct {
	TeamID    uuid.UUID
	ChannelID uuid.UUID
	Name      *string
	Config    map[string]any
	Enabled   *bool
}

// TestNotificationChannelResult reports connectivity test execution results.
type TestNotificationChannelResult struct {
	Success   bool
	Message   string
	LatencyMS int32
}

// CreateAlertRuleInput captures fields to create a Team AlertRule.
type CreateAlertRuleInput struct {
	TeamID       uuid.UUID
	Name         string
	Conditions   domain.AlertRuleConditions
	ChannelIDs   []uuid.UUID
	DeliveryMode domain.DeliveryMode
	DigestCron   string
	Timezone     string
	Enabled      bool
}

// UpdateAlertRuleInput captures partial updates on a Team AlertRule.
type UpdateAlertRuleInput struct {
	TeamID            uuid.UUID
	RuleID            uuid.UUID
	Name              *string
	Conditions        *domain.AlertRuleConditions
	ChannelIDs        []uuid.UUID
	ReplaceChannelIDs bool
	DeliveryMode      *domain.DeliveryMode
	DigestCron        *string
	Timezone          *string
	Enabled           *bool
}

// AlertService manages Team-owned NotificationChannels, AlertRules, connectivity tests,
// and AlertDelivery audit history with RBAC enforcement and AuditLog attribution.
type AlertService struct {
	alerts    domain.AlertRepository
	teams     domain.TeamRepository
	audit     *auth.AuditLogger
	engine    *notify.Engine
	scheduler *notify.DigestScheduler
}

// NewAlertService constructs an AlertService.
func NewAlertService(deps AlertServiceDeps) *AlertService {
	engine := deps.Engine
	if engine == nil {
		engine = notify.NewEngine(notify.EngineDeps{
			Alerts: deps.Alerts,
			Teams:  deps.Teams,
		})
	}
	return &AlertService{
		alerts:    deps.Alerts,
		teams:     deps.Teams,
		audit:     auth.NewAuditLogger(deps.AuditLogs),
		engine:    engine,
		scheduler: deps.Scheduler,
	}
}

// ResolveTeamID resolves a Team UUID or slug into a canonical Team UUID.
func (s *AlertService) ResolveTeamID(ctx context.Context, idOrSlug string) (uuid.UUID, error) {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return uuid.Nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if id, err := uuid.Parse(trimmed); err == nil {
		if s.teams != nil {
			team, err := s.teams.GetByID(ctx, id)
			if err != nil {
				return uuid.Nil, err
			}
			return team.ID, nil
		}
		return id, nil
	}
	if s.teams == nil {
		return uuid.Nil, fmt.Errorf("%w: invalid team_id UUID", domain.ErrInvalidInput)
	}
	team, err := s.teams.GetByIDOrSlug(ctx, trimmed)
	if err != nil {
		return uuid.Nil, err
	}
	return team.ID, nil
}

// --- Notification Channels ---

// CreateNotificationChannel creates a new Team NotificationChannel, validates its configuration,
// records an AuditLog entry, and returns the channel with secret fields redacted.
func (s *AlertService) CreateNotificationChannel(ctx context.Context, input CreateNotificationChannelInput) (*domain.NotificationChannel, error) {
	if input.TeamID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}
	if err := s.ensureTeamExists(ctx, input.TeamID); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: channel name is required", domain.ErrInvalidInput)
	}
	if !input.ChannelType.IsValid() {
		return nil, fmt.Errorf("%w: unsupported channel_type %q", domain.ErrInvalidInput, input.ChannelType)
	}

	cfg := cloneAlertConfigMap(input.Config)
	if err := s.validateChannelConfig(input.ChannelType, cfg); err != nil {
		return nil, err
	}

	ch := &domain.NotificationChannel{
		TeamID:          input.TeamID,
		Name:            name,
		ChannelType:     input.ChannelType,
		ConfigEncrypted: cfg,
		Enabled:         input.Enabled,
	}
	if err := s.alerts.CreateChannel(ctx, ch); err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "notification_channel.create", "notification_channel", ch.ID.String(), map[string]any{
		"team_id":      ch.TeamID.String(),
		"name":         ch.Name,
		"channel_type": string(ch.ChannelType),
		"enabled":      ch.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return redactChannel(ch), nil
}

// ListNotificationChannels lists NotificationChannels owned by filter.TeamID with secrets redacted.
func (s *AlertService) ListNotificationChannels(ctx context.Context, filter domain.ChannelFilter) ([]*domain.NotificationChannel, domain.PageResult, error) {
	if filter.TeamID == uuid.Nil {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertRead(ctx, filter.TeamID); err != nil {
		return nil, domain.PageResult{}, err
	}
	if filter.ChannelType != "" && !filter.ChannelType.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid channel_type %q", domain.ErrInvalidInput, filter.ChannelType)
	}

	filter.Page = filter.Page.Normalize()
	items, total, err := s.alerts.ListChannels(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}

	redacted := make([]*domain.NotificationChannel, 0, len(items))
	for _, ch := range items {
		redacted = append(redacted, redactChannel(ch))
	}
	return redacted, domain.NewPageResult(filter.Page, total), nil
}

// UpdateNotificationChannel updates a Team NotificationChannel, preserving previously stored secrets
// when callers echo back redacted placeholders, and records an AuditLog entry.
func (s *AlertService) UpdateNotificationChannel(ctx context.Context, input UpdateNotificationChannelInput) (*domain.NotificationChannel, error) {
	if input.TeamID == uuid.Nil || input.ChannelID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and channel id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}

	ch, err := s.alerts.GetChannelByID(ctx, input.TeamID, input.ChannelID)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, 3)
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: channel name must not be empty", domain.ErrInvalidInput)
		}
		ch.Name = name
		changed = append(changed, "name")
	}
	if input.Config != nil {
		merged := mergePreservingRedactedSecrets(ch.ChannelType, ch.ConfigEncrypted, input.Config)
		if err := s.validateChannelConfig(ch.ChannelType, merged); err != nil {
			return nil, err
		}
		ch.ConfigEncrypted = merged
		changed = append(changed, "config")
	}
	if input.Enabled != nil {
		ch.Enabled = *input.Enabled
		changed = append(changed, "enabled")
	}

	if err := s.alerts.UpdateChannel(ctx, ch); err != nil {
		return nil, err
	}

	if err := s.audit.Record(ctx, "notification_channel.update", "notification_channel", ch.ID.String(), map[string]any{
		"team_id":        ch.TeamID.String(),
		"changed_fields": changed,
		"enabled":        ch.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return redactChannel(ch), nil
}

// DeleteNotificationChannel removes a Team NotificationChannel and records an AuditLog entry.
func (s *AlertService) DeleteNotificationChannel(ctx context.Context, teamID, channelID uuid.UUID) error {
	if teamID == uuid.Nil || channelID == uuid.Nil {
		return fmt.Errorf("%w: team_id and channel id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, teamID); err != nil {
		return err
	}

	if err := s.alerts.DeleteChannel(ctx, teamID, channelID); err != nil {
		return err
	}

	if err := s.audit.Record(ctx, "notification_channel.delete", "notification_channel", channelID.String(), map[string]any{
		"team_id": teamID.String(),
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

// TestNotificationChannel dispatches a test payload to the specified NotificationChannel
// using its stored (unredacted) configuration and returns success status and round-trip latency.
func (s *AlertService) TestNotificationChannel(ctx context.Context, teamID, channelID uuid.UUID, message string) (*TestNotificationChannelResult, error) {
	if teamID == uuid.Nil || channelID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and channel id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, teamID); err != nil {
		return nil, err
	}

	ch, err := s.alerts.GetChannelByID(ctx, teamID, channelID)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	sendErr := s.engine.TestChannel(ctx, ch, message)
	latencyMS := int32(time.Since(start).Milliseconds())

	res := &TestNotificationChannelResult{
		Success:   sendErr == nil,
		Message:   "Test notification delivered successfully",
		LatencyMS: latencyMS,
	}
	if sendErr != nil {
		res.Message = sendErr.Error()
	}

	if err := s.audit.Record(ctx, "notification_channel.test", "notification_channel", ch.ID.String(), map[string]any{
		"team_id":      teamID.String(),
		"channel_type": string(ch.ChannelType),
		"success":      res.Success,
		"latency_ms":   latencyMS,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return res, nil
}

// --- Alert Rules ---

// CreateAlertRule creates a new Team-owned AlertRule, validates conditions, channels, and digest schedule,
// syncs the DigestScheduler if applicable, and writes an AuditLog entry.
func (s *AlertService) CreateAlertRule(ctx context.Context, input CreateAlertRuleInput) (*domain.AlertRule, error) {
	if input.TeamID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}
	if err := s.ensureTeamExists(ctx, input.TeamID); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: alert rule name is required", domain.ErrInvalidInput)
	}

	conds, err := normalizeAndValidateConditions(input.Conditions)
	if err != nil {
		return nil, err
	}

	mode := input.DeliveryMode
	if mode == "" {
		mode = domain.DeliveryModeImmediate
	}
	if !mode.IsValid() {
		return nil, fmt.Errorf("%w: unsupported delivery_mode %q", domain.ErrInvalidInput, mode)
	}

	tz := strings.TrimSpace(input.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return nil, fmt.Errorf("%w: invalid timezone %q: %v", domain.ErrInvalidInput, tz, err)
	}

	digestCron := strings.TrimSpace(input.DigestCron)
	if mode == domain.DeliveryModeDigest {
		if err := notify.ValidateDigestSchedule(digestCron, tz); err != nil {
			return nil, err
		}
	} else {
		digestCron = ""
	}

	channelIDs, err := s.validateTeamChannels(ctx, input.TeamID, input.ChannelIDs)
	if err != nil {
		return nil, err
	}

	rule := &domain.AlertRule{
		TeamID:       input.TeamID,
		Name:         name,
		Conditions:   conds,
		ChannelIDs:   channelIDs,
		DeliveryMode: mode,
		DigestCron:   digestCron,
		Timezone:     tz,
		Enabled:      input.Enabled,
	}
	if err := s.alerts.CreateRule(ctx, rule); err != nil {
		return nil, err
	}

	if s.scheduler != nil {
		_ = s.scheduler.ScheduleRule(rule)
	}

	if err := s.audit.Record(ctx, "alert_rule.create", "alert_rule", rule.ID.String(), map[string]any{
		"team_id":       rule.TeamID.String(),
		"name":          rule.Name,
		"delivery_mode": string(rule.DeliveryMode),
		"channel_count": len(rule.ChannelIDs),
		"enabled":       rule.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return rule, nil
}

// ListAlertRules returns paginated AlertRules belonging to filter.TeamID.
func (s *AlertService) ListAlertRules(ctx context.Context, filter domain.AlertRuleFilter) ([]*domain.AlertRule, domain.PageResult, error) {
	if filter.TeamID == uuid.Nil {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertRead(ctx, filter.TeamID); err != nil {
		return nil, domain.PageResult{}, err
	}

	filter.Page = filter.Page.Normalize()
	rules, total, err := s.alerts.ListRules(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return rules, domain.NewPageResult(filter.Page, total), nil
}

// UpdateAlertRule applies partial updates to a Team AlertRule, updates the DigestScheduler,
// and emits an AuditLog entry.
func (s *AlertService) UpdateAlertRule(ctx context.Context, input UpdateAlertRuleInput) (*domain.AlertRule, error) {
	if input.TeamID == uuid.Nil || input.RuleID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id and rule id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, input.TeamID); err != nil {
		return nil, err
	}

	rule, err := s.alerts.GetRuleByID(ctx, input.TeamID, input.RuleID)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, 7)
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: alert rule name must not be empty", domain.ErrInvalidInput)
		}
		rule.Name = name
		changed = append(changed, "name")
	}
	if input.Conditions != nil {
		conds, err := normalizeAndValidateConditions(*input.Conditions)
		if err != nil {
			return nil, err
		}
		rule.Conditions = conds
		changed = append(changed, "conditions")
	}
	if input.ReplaceChannelIDs || len(input.ChannelIDs) > 0 {
		var targetIDs []uuid.UUID
		if input.ReplaceChannelIDs {
			targetIDs = input.ChannelIDs
		} else {
			targetIDs = append(append([]uuid.UUID(nil), rule.ChannelIDs...), input.ChannelIDs...)
		}
		validIDs, err := s.validateTeamChannels(ctx, input.TeamID, targetIDs)
		if err != nil {
			return nil, err
		}
		rule.ChannelIDs = validIDs
		changed = append(changed, "channel_ids")
	}
	if input.DeliveryMode != nil {
		if !input.DeliveryMode.IsValid() {
			return nil, fmt.Errorf("%w: unsupported delivery_mode %q", domain.ErrInvalidInput, *input.DeliveryMode)
		}
		rule.DeliveryMode = *input.DeliveryMode
		changed = append(changed, "delivery_mode")
	}
	if input.DigestCron != nil {
		rule.DigestCron = strings.TrimSpace(*input.DigestCron)
		changed = append(changed, "digest_cron")
	}
	if input.Timezone != nil {
		tz := strings.TrimSpace(*input.Timezone)
		if tz == "" {
			tz = "UTC"
		}
		if _, err := time.LoadLocation(tz); err != nil {
			return nil, fmt.Errorf("%w: invalid timezone %q: %v", domain.ErrInvalidInput, tz, err)
		}
		rule.Timezone = tz
		changed = append(changed, "timezone")
	}
	if input.Enabled != nil {
		rule.Enabled = *input.Enabled
		changed = append(changed, "enabled")
	}

	if rule.DeliveryMode == domain.DeliveryModeDigest {
		if err := notify.ValidateDigestSchedule(rule.DigestCron, rule.Timezone); err != nil {
			return nil, err
		}
	} else {
		rule.DigestCron = ""
	}

	if err := s.alerts.UpdateRule(ctx, rule); err != nil {
		return nil, err
	}

	if s.scheduler != nil {
		_ = s.scheduler.ScheduleRule(rule)
	}

	if err := s.audit.Record(ctx, "alert_rule.update", "alert_rule", rule.ID.String(), map[string]any{
		"team_id":        rule.TeamID.String(),
		"changed_fields": changed,
		"delivery_mode":  string(rule.DeliveryMode),
		"enabled":        rule.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return rule, nil
}

// DeleteAlertRule removes a Team AlertRule, unschedules any digest job, and writes an AuditLog entry.
func (s *AlertService) DeleteAlertRule(ctx context.Context, teamID, ruleID uuid.UUID) error {
	if teamID == uuid.Nil || ruleID == uuid.Nil {
		return fmt.Errorf("%w: team_id and rule id are required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertWrite(ctx, teamID); err != nil {
		return err
	}

	if err := s.alerts.DeleteRule(ctx, teamID, ruleID); err != nil {
		return err
	}

	if s.scheduler != nil {
		s.scheduler.UnscheduleRule(ruleID)
	}

	if err := s.audit.Record(ctx, "alert_rule.delete", "alert_rule", ruleID.String(), map[string]any{
		"team_id": teamID.String(),
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}
	return nil
}

// ListAlertDeliveries returns paginated AlertDelivery audit records for filter.TeamID.
func (s *AlertService) ListAlertDeliveries(ctx context.Context, filter domain.AlertDeliveryFilter) ([]*domain.AlertDeliveryView, domain.PageResult, error) {
	if filter.TeamID == uuid.Nil {
		return nil, domain.PageResult{}, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if err := s.authorizeAlertRead(ctx, filter.TeamID); err != nil {
		return nil, domain.PageResult{}, err
	}
	if filter.Status != "" && !filter.Status.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid delivery status %q", domain.ErrInvalidInput, filter.Status)
	}

	filter.Page = filter.Page.Normalize()
	views, total, err := s.alerts.ListDeliveries(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return views, domain.NewPageResult(filter.Page, total), nil
}

// --- RBAC, Validation & Redaction Helpers ---

func (s *AlertService) authorizeAlertRead(ctx context.Context, teamID uuid.UUID) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if p.IsAnalystOrAdmin() {
		return nil
	}
	if p.IsAgent() {
		if !p.CanReadIntel() && !p.CanReadAssets() {
			return fmt.Errorf("%w: insufficient token scope to read team alerts", domain.ErrForbidden)
		}
		if p.TeamID != nil && *p.TeamID != uuid.Nil && *p.TeamID != teamID {
			return fmt.Errorf("%w: api token is scoped to a different team", domain.ErrForbidden)
		}
		return nil
	}
	if s.teams == nil {
		return nil
	}
	if _, err := s.teams.GetMembership(ctx, teamID, p.UserID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: must be a member of team to view alert configuration", domain.ErrForbidden)
		}
		return err
	}
	return nil
}

func (s *AlertService) authorizeAlertWrite(ctx context.Context, teamID uuid.UUID) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if p.IsAnalystOrAdmin() {
		if p.IsAgent() && p.TeamID != nil && *p.TeamID != uuid.Nil && *p.TeamID != teamID {
			return fmt.Errorf("%w: api token is scoped to a different team", domain.ErrForbidden)
		}
		return nil
	}
	if p.IsAgent() {
		return fmt.Errorf("%w: admin scope required for alert configuration mutations", domain.ErrForbidden)
	}
	if s.teams == nil {
		return fmt.Errorf("%w: admin, analyst, or team lead role required", domain.ErrForbidden)
	}
	membership, err := s.teams.GetMembership(ctx, teamID, p.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: must be an admin, analyst, or team lead to manage alerts", domain.ErrForbidden)
		}
		return err
	}
	if membership.TeamRole != domain.TeamRoleLead {
		return fmt.Errorf("%w: team lead role required to manage notification channels and alert rules", domain.ErrForbidden)
	}
	return nil
}

func (s *AlertService) ensureTeamExists(ctx context.Context, teamID uuid.UUID) error {
	if s.teams == nil {
		return nil
	}
	_, err := s.teams.GetByID(ctx, teamID)
	return err
}

func (s *AlertService) validateChannelConfig(chType domain.ChannelType, cfg map[string]any) error {
	if s.engine != nil && s.engine.Registry() != nil {
		return s.engine.Registry().ValidateConfig(chType, cfg)
	}
	return channels.ValidateConfig(chType, cfg)
}

func (s *AlertService) validateTeamChannels(ctx context.Context, teamID uuid.UUID, ids []uuid.UUID) ([]uuid.UUID, error) {
	if len(ids) == 0 {
		return []uuid.UUID{}, nil
	}
	unique := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]struct{}, len(ids))
	for _, id := range ids {
		if id == uuid.Nil {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return []uuid.UUID{}, nil
	}

	found, err := s.alerts.ListChannelsByIDs(ctx, unique)
	if err != nil {
		return nil, err
	}
	foundByID := make(map[uuid.UUID]*domain.NotificationChannel, len(found))
	for _, ch := range found {
		foundByID[ch.ID] = ch
	}
	for _, id := range unique {
		ch, ok := foundByID[id]
		if !ok {
			return nil, fmt.Errorf("%w: notification channel %s not found", domain.ErrInvalidInput, id)
		}
		if ch.TeamID != teamID {
			return nil, fmt.Errorf("%w: notification channel %s belongs to a different team", domain.ErrForbidden, id)
		}
	}
	return unique, nil
}

func normalizeAndValidateConditions(in domain.AlertRuleConditions) (domain.AlertRuleConditions, error) {
	out := in
	if out.MinSeverity != "" {
		out.MinSeverity = domain.Severity(strings.ToUpper(strings.TrimSpace(string(out.MinSeverity))))
		if !out.MinSeverity.IsValid() {
			return domain.AlertRuleConditions{}, fmt.Errorf("%w: invalid min_severity %q", domain.ErrInvalidInput, in.MinSeverity)
		}
	}
	if out.MinMatchConfidence != "" {
		out.MinMatchConfidence = domain.MatchConfidence(strings.ToLower(strings.TrimSpace(string(out.MinMatchConfidence))))
		if !out.MinMatchConfidence.IsValid() {
			return domain.AlertRuleConditions{}, fmt.Errorf("%w: invalid min_match_confidence %q", domain.ErrInvalidInput, in.MinMatchConfidence)
		}
	}
	out.Regions = cleanUpperStrings(out.Regions)
	out.SourceSlugs = cleanLowerStrings(out.SourceSlugs)
	return out, nil
}

func cleanUpperStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.ToUpper(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func cleanLowerStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func cloneAlertConfigMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneAlertConfigMap(tv)
		case []any:
			cp := make([]any, len(tv))
			copy(cp, tv)
			out[k] = cp
		case []string:
			cp := make([]string, len(tv))
			copy(cp, tv)
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

func redactChannel(ch *domain.NotificationChannel) *domain.NotificationChannel {
	if ch == nil {
		return nil
	}
	cp := *ch
	cp.ConfigEncrypted = RedactChannelConfig(ch.ChannelType, ch.ConfigEncrypted)
	return &cp
}

// RedactChannelConfig returns a cloned config map with sensitive credential fields
// (SMTP password, HMAC secret, auth headers, and webhook token segments) masked.
func RedactChannelConfig(channelType domain.ChannelType, cfg map[string]any) map[string]any {
	out := cloneAlertConfigMap(cfg)
	for k, v := range out {
		low := strings.ToLower(strings.TrimSpace(k))
		if isSecretConfigKey(low) {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out[k] = RedactedSecretPlaceholder
			}
			continue
		}
		if low == "headers" {
			if hdrs, ok := v.(map[string]any); ok {
				for hk, hv := range hdrs {
					if isSecretHeaderKey(hk) {
						if s, ok := hv.(string); ok && strings.TrimSpace(s) != "" {
							hdrs[hk] = RedactedSecretPlaceholder
						}
					}
				}
			}
			continue
		}
		if (low == "webhook_url" || (low == "url" && channelType != domain.ChannelTypeWebhook)) &&
			(channelType == domain.ChannelTypeSlack || channelType == domain.ChannelTypeTeams || channelType == domain.ChannelTypeDiscord) {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out[k] = maskWebhookURLToken(s)
			}
		}
	}
	return out
}

func mergePreservingRedactedSecrets(channelType domain.ChannelType, existing, incoming map[string]any) map[string]any {
	merged := cloneAlertConfigMap(incoming)
	for k, oldVal := range existing {
		low := strings.ToLower(strings.TrimSpace(k))
		if isSecretConfigKey(low) {
			newVal, present := merged[k]
			if !present {
				merged[k] = oldVal
				continue
			}
			if s, ok := newVal.(string); ok && strings.TrimSpace(s) == RedactedSecretPlaceholder {
				merged[k] = oldVal
			}
			continue
		}
		if low == "headers" {
			oldHdrs, okOld := oldVal.(map[string]any)
			newHdrs, okNew := merged[k].(map[string]any)
			if okOld && okNew {
				for hk, hv := range newHdrs {
					if s, ok := hv.(string); ok && strings.TrimSpace(s) == RedactedSecretPlaceholder {
						if prev, hasPrev := oldHdrs[hk]; hasPrev {
							newHdrs[hk] = prev
						}
					}
				}
			}
			continue
		}
		if (low == "webhook_url" || (low == "url" && channelType != domain.ChannelTypeWebhook)) &&
			(channelType == domain.ChannelTypeSlack || channelType == domain.ChannelTypeTeams || channelType == domain.ChannelTypeDiscord) {
			if newStr, ok := merged[k].(string); ok {
				if oldStr, okOld := oldVal.(string); okOld && (strings.TrimSpace(newStr) == RedactedSecretPlaceholder || newStr == maskWebhookURLToken(oldStr)) {
					merged[k] = oldStr
				}
			}
		}
	}
	return merged
}

func isSecretConfigKey(low string) bool {
	switch low {
	case "secret", "password", "smtp_password", "pass", "token", "api_key", "auth_token", "webhook_secret":
		return true
	default:
		return strings.Contains(low, "password") || strings.Contains(low, "secret")
	}
}

func isSecretHeaderKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	return low == "authorization" || strings.Contains(low, "token") || strings.Contains(low, "secret") || strings.Contains(low, "api-key") || strings.Contains(low, "apikey")
}

func maskWebhookURLToken(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return RedactedSecretPlaceholder
	}
	path := u.Path
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) >= 2 && segs[len(segs)-1] != "" {
		segs[len(segs)-1] = RedactedSecretPlaceholder
		path = "/" + strings.Join(segs, "/")
	}
	masked := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, path)
	if u.RawQuery != "" {
		masked += "?redacted=1"
	}
	return masked
}
