package service

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	defaultCustomSourceCron = "0 */30 * * * *"
	defaultVendorPriority   = 15
	defaultCustomPriority   = 30
)

var sourceSlugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// CollectorRunner triggers immediate or ranged Collector executions (implemented by *collector.Scheduler).
type CollectorRunner interface {
	RunSource(ctx context.Context, slugOrID string, opts collector.RunOptions) (*domain.CollectorRun, error)
}

// CreateSourceInput captures parameters for registering a custom Source (CSAF 2.0 or RSS/Atom).
type CreateSourceInput struct {
	Slug         string
	Name         string
	Category     string
	Region       string
	Protocol     string
	TrustTier    domain.TrustTier
	PriorityRank int
	ScheduleCron string
	Config       map[string]any
	Enabled      bool
}

// UpdateSourceInput captures partial updates to an existing Source.
type UpdateSourceInput struct {
	IDOrSlug     string
	Name         *string
	Region       *string
	TrustTier    *domain.TrustTier
	PriorityRank *int
	ScheduleCron *string
	Config       map[string]any
	HasConfig    bool
	Enabled      *bool
}

// TriggerCollectorInput captures parameters for an immediate or ranged manual Collector run.
type TriggerCollectorInput struct {
	IDOrSlug   string
	IsBackfill bool
	Since      *time.Time
	Until      *time.Time
}

// ListCollectorRunsInput captures filtering parameters for querying Collector execution history.
type ListCollectorRunsInput struct {
	SourceIDOrSlug string
	Status         domain.CollectorRunStatus
	Page           domain.PageRequest
}

// SourceService manages Sources, custom CSAF/RSS configuration, Collector health, manual triggers,
// and execution history with RBAC enforcement and immutable audit logging.
type SourceService struct {
	sources domain.SourceRepository
	runs    domain.CollectorRunRepository
	runner  CollectorRunner
	audit   *auth.AuditLogger
}

// NewSourceService constructs a SourceService wired to repositories, optional CollectorRunner, and AuditLogRepository.
func NewSourceService(
	sources domain.SourceRepository,
	runs domain.CollectorRunRepository,
	runner CollectorRunner,
	auditLogs domain.AuditLogRepository,
) *SourceService {
	return &SourceService{
		sources: sources,
		runs:    runs,
		runner:  runner,
		audit:   auth.NewAuditLogger(auditLogs),
	}
}

// ListSources lists configured Sources with optional region, category, and enabled filters.
func (s *SourceService) ListSources(ctx context.Context, filter domain.SourceFilter) ([]*domain.Source, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	if !p.CanReadIntel() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: intel:read scope required to list sources", domain.ErrForbidden)
	}

	filter.Region = strings.ToUpper(strings.TrimSpace(filter.Region))
	filter.Category = strings.ToLower(strings.TrimSpace(filter.Category))

	sources, total, err := s.sources.List(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return sources, domain.NewPageResult(filter.Page, total), nil
}

// GetSource retrieves a single Source by UUID or slug.
func (s *SourceService) GetSource(ctx context.Context, idOrSlug string) (*domain.Source, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.CanReadIntel() {
		return nil, fmt.Errorf("%w: intel:read scope required to view source", domain.ErrForbidden)
	}
	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return nil, fmt.Errorf("%w: source id or slug is required", domain.ErrInvalidInput)
	}
	return s.sources.GetByIDOrSlug(ctx, idOrSlug)
}

// CreateSource creates a custom feed Source (csaf_2_0, rss, or atom). Admin only.
func (s *SourceService) CreateSource(ctx context.Context, input CreateSourceInput) (*domain.Source, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsAdmin() {
		return nil, fmt.Errorf("%w: admin role required to create sources", domain.ErrForbidden)
	}

	slug, err := validateSourceSlug(input.Slug)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: source name is required", domain.ErrInvalidInput)
	}

	protocol, err := validateCustomProtocol(input.Protocol)
	if err != nil {
		return nil, err
	}

	cfg := cloneConfigMap(input.Config)
	if err := validateProtocolConfig(protocol, cfg); err != nil {
		return nil, err
	}

	category := strings.ToLower(strings.TrimSpace(input.Category))
	if category == "" {
		category = "vendor"
	}

	region := strings.ToUpper(strings.TrimSpace(input.Region))
	if region == "" {
		region = "GLOBAL"
	}

	trustTier := input.TrustTier
	if trustTier == "" {
		trustTier = domain.TrustTierTrusted
	}
	if !trustTier.IsValid() {
		return nil, fmt.Errorf("%w: invalid trust_tier %q", domain.ErrInvalidInput, trustTier)
	}

	priority := input.PriorityRank
	if priority < 0 {
		return nil, fmt.Errorf("%w: priority_rank must be non-negative", domain.ErrInvalidInput)
	}
	if priority == 0 {
		if category == "vendor" {
			priority = defaultVendorPriority
		} else {
			priority = defaultCustomPriority
		}
	}

	scheduleCron := strings.TrimSpace(input.ScheduleCron)
	if scheduleCron == "" {
		if rawCron, ok := cfg["schedule_cron"].(string); ok {
			scheduleCron = strings.TrimSpace(rawCron)
		}
	}
	if scheduleCron == "" {
		scheduleCron = defaultCustomSourceCron
	}
	if err := collector.ValidateCronSchedule(scheduleCron); err != nil {
		return nil, err
	}

	src := &domain.Source{
		Slug:         slug,
		Name:         name,
		Category:     category,
		Region:       region,
		Protocol:     protocol,
		TrustTier:    trustTier,
		PriorityRank: priority,
		ScheduleCron: scheduleCron,
		Config:       cfg,
		Enabled:      input.Enabled,
		BuiltIn:      false,
		CursorState:  map[string]any{},
	}

	if err := s.sources.Create(ctx, src); err != nil {
		return nil, err
	}

	hydrated, err := s.sources.GetByID(ctx, src.ID)
	if err == nil {
		src = hydrated
	}

	if err := s.audit.Record(ctx, "source.create", "source", src.ID.String(), map[string]any{
		"slug":          src.Slug,
		"name":          src.Name,
		"protocol":      src.Protocol,
		"region":        src.Region,
		"trust_tier":    string(src.TrustTier),
		"priority_rank": src.PriorityRank,
		"enabled":       src.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return src, nil
}

// UpdateSource partially updates a Source's name, region, trust tier, priority, schedule, config, or enabled state. Admin only.
func (s *SourceService) UpdateSource(ctx context.Context, input UpdateSourceInput) (*domain.Source, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsAdmin() {
		return nil, fmt.Errorf("%w: admin role required to update sources", domain.ErrForbidden)
	}

	idOrSlug := strings.TrimSpace(input.IDOrSlug)
	if idOrSlug == "" {
		return nil, fmt.Errorf("%w: source id or slug is required", domain.ErrInvalidInput)
	}

	src, err := s.sources.GetByIDOrSlug(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, 7)

	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: source name must not be empty", domain.ErrInvalidInput)
		}
		src.Name = name
		changed = append(changed, "name")
	}

	if input.Region != nil {
		region := strings.ToUpper(strings.TrimSpace(*input.Region))
		if region == "" {
			return nil, fmt.Errorf("%w: source region must not be empty", domain.ErrInvalidInput)
		}
		src.Region = region
		changed = append(changed, "region")
	}

	if input.TrustTier != nil {
		if !input.TrustTier.IsValid() {
			return nil, fmt.Errorf("%w: invalid trust_tier %q", domain.ErrInvalidInput, *input.TrustTier)
		}
		src.TrustTier = *input.TrustTier
		changed = append(changed, "trust_tier")
	}

	if input.PriorityRank != nil {
		if *input.PriorityRank <= 0 {
			return nil, fmt.Errorf("%w: priority_rank must be positive", domain.ErrInvalidInput)
		}
		src.PriorityRank = *input.PriorityRank
		changed = append(changed, "priority_rank")
	}

	if input.HasConfig {
		cfg := cloneConfigMap(input.Config)
		if !src.BuiltIn && isCustomFeedProtocol(src.Protocol) {
			if err := validateProtocolConfig(src.Protocol, cfg); err != nil {
				return nil, err
			}
		}
		src.Config = cfg
		changed = append(changed, "config")

		if input.ScheduleCron == nil {
			if rawCron, ok := cfg["schedule_cron"].(string); ok && strings.TrimSpace(rawCron) != "" {
				cronExpr := strings.TrimSpace(rawCron)
				if err := collector.ValidateCronSchedule(cronExpr); err != nil {
					return nil, err
				}
				src.ScheduleCron = cronExpr
				changed = append(changed, "schedule_cron")
			}
		}
	}

	if input.ScheduleCron != nil {
		cronExpr := strings.TrimSpace(*input.ScheduleCron)
		if err := collector.ValidateCronSchedule(cronExpr); err != nil {
			return nil, err
		}
		src.ScheduleCron = cronExpr
		changed = append(changed, "schedule_cron")
	}

	if input.Enabled != nil {
		src.Enabled = *input.Enabled
		changed = append(changed, "enabled")
	}

	if err := s.sources.Update(ctx, src); err != nil {
		return nil, err
	}

	hydrated, err := s.sources.GetByID(ctx, src.ID)
	if err == nil {
		src = hydrated
	}

	if err := s.audit.Record(ctx, "source.update", "source", src.ID.String(), map[string]any{
		"slug":           src.Slug,
		"changed_fields": changed,
		"enabled":        src.Enabled,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return src, nil
}

// DeleteSource deletes a custom (non-built-in) Source. Built-in core Sources cannot be deleted. Admin only.
func (s *SourceService) DeleteSource(ctx context.Context, idOrSlug string) error {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return fmt.Errorf("%w: admin role required to delete sources", domain.ErrForbidden)
	}

	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return fmt.Errorf("%w: source id or slug is required", domain.ErrInvalidInput)
	}

	src, err := s.sources.GetByIDOrSlug(ctx, idOrSlug)
	if err != nil {
		return err
	}
	if src.BuiltIn {
		return fmt.Errorf("%w: built-in source %q cannot be deleted; disable it instead", domain.ErrForbidden, src.Slug)
	}

	if err := s.sources.Delete(ctx, src.ID); err != nil {
		if strings.Contains(err.Error(), "advisories_source_id_fkey") {
			return fmt.Errorf("%w: source %q has existing advisories and cannot be deleted; disable it instead", domain.ErrConflict, src.Slug)
		}
		return err
	}

	if err := s.audit.Record(ctx, "source.delete", "source", src.ID.String(), map[string]any{
		"slug": src.Slug,
		"name": src.Name,
	}); err != nil {
		return fmt.Errorf("record audit log: %w", err)
	}

	return nil
}

// TriggerCollector triggers an immediate (or bounded backfill) Collector run via Scheduler. Admin or Analyst only.
func (s *SourceService) TriggerCollector(ctx context.Context, input TriggerCollectorInput) (*domain.CollectorRun, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsAnalystOrAdmin() {
		return nil, fmt.Errorf("%w: admin or analyst role required to trigger collectors", domain.ErrForbidden)
	}

	idOrSlug := strings.TrimSpace(input.IDOrSlug)
	if idOrSlug == "" {
		return nil, fmt.Errorf("%w: source id or slug is required", domain.ErrInvalidInput)
	}
	if input.Since != nil && input.Until != nil && input.Since.After(*input.Until) {
		return nil, fmt.Errorf("%w: since timestamp must not be after until timestamp", domain.ErrInvalidInput)
	}

	src, err := s.sources.GetByIDOrSlug(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	if src.Protocol == "manual" || src.Protocol == "agent" {
		return nil, fmt.Errorf("%w: source %q is not an automated collector", domain.ErrInvalidInput, src.Slug)
	}
	if s.runner == nil {
		return nil, fmt.Errorf("%w: collector scheduler is not configured", domain.ErrInvalidInput)
	}

	run, runErr := s.runner.RunSource(ctx, src.Slug, collector.RunOptions{
		Since:      input.Since,
		Until:      input.Until,
		IsBackfill: input.IsBackfill,
	})
	if run == nil {
		return nil, runErr
	}

	if err := s.audit.Record(ctx, "source.trigger", "source", src.ID.String(), map[string]any{
		"slug":           src.Slug,
		"run_id":         run.ID.String(),
		"status":         string(run.Status),
		"is_backfill":    run.IsBackfill,
		"items_fetched":  run.ItemsFetched,
		"items_upserted": run.ItemsUpserted,
	}); err != nil {
		return nil, fmt.Errorf("record audit log: %w", err)
	}

	return run, nil
}

// ListCollectorRuns returns paginated Collector execution records, optionally filtered by source (UUID or slug) and status.
func (s *SourceService) ListCollectorRuns(ctx context.Context, input ListCollectorRunsInput) ([]*domain.CollectorRun, domain.PageResult, error) {
	p, err := auth.MustPrincipal(ctx)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	if !p.CanReadIntel() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: intel:read scope required to list collector runs", domain.ErrForbidden)
	}

	var sourceID *uuid.UUID
	if trimmed := strings.TrimSpace(input.SourceIDOrSlug); trimmed != "" {
		src, err := s.sources.GetByIDOrSlug(ctx, trimmed)
		if err != nil {
			return nil, domain.PageResult{}, err
		}
		id := src.ID
		sourceID = &id
	}

	if input.Status != "" && !input.Status.IsValid() {
		return nil, domain.PageResult{}, fmt.Errorf("%w: invalid collector run status %q", domain.ErrInvalidInput, input.Status)
	}

	runs, total, err := s.runs.List(ctx, domain.CollectorRunFilter{
		SourceID: sourceID,
		Status:   input.Status,
		Page:     input.Page,
	})
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return runs, domain.NewPageResult(input.Page, total), nil
}

func validateSourceSlug(raw string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if slug == "" || len(slug) > 64 || !sourceSlugRE.MatchString(slug) {
		return "", fmt.Errorf("%w: source slug must be 1-64 lowercase alphanumeric characters or hyphens", domain.ErrInvalidInput)
	}
	return slug, nil
}

func validateCustomProtocol(raw string) (string, error) {
	proto := strings.ToLower(strings.TrimSpace(raw))
	switch proto {
	case "csaf_2_0", "rss", "atom":
		return proto, nil
	default:
		return "", fmt.Errorf("%w: unsupported custom source protocol %q (supported: csaf_2_0, rss, atom)", domain.ErrInvalidInput, raw)
	}
}

func isCustomFeedProtocol(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "csaf_2_0", "rss", "atom":
		return true
	default:
		return false
	}
}

func validateProtocolConfig(protocol string, cfg map[string]any) error {
	switch protocol {
	case "csaf_2_0":
		rawURL := firstStringConfig(cfg, "provider_metadata_url", "feed_url", "url")
		if err := validateHTTPURL(rawURL); err != nil {
			return fmt.Errorf("%w: csaf_2_0 config requires a valid http(s) provider_metadata_url or feed_url: %v", domain.ErrInvalidInput, err)
		}
	case "rss", "atom":
		rawURL := firstStringConfig(cfg, "feed_url", "url")
		if err := validateHTTPURL(rawURL); err != nil {
			return fmt.Errorf("%w: %s config requires a valid http(s) feed_url: %v", domain.ErrInvalidInput, protocol, err)
		}
	}
	return nil
}

func firstStringConfig(cfg map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := cfg[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func validateHTTPURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("URL is empty")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("URL must have http or https scheme and non-empty host")
	}
	return nil
}

func cloneConfigMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}
