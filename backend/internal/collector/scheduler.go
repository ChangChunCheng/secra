package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

const (
	// DefaultBackfillDays is the initial backfill window for non-KEV sources on cold start.
	DefaultBackfillDays = 90
	// DefaultScheduleCron is the fallback hourly schedule when a source has no configured cron.
	DefaultScheduleCron = "0 0 * * * *"
	// SourceSlugCISAKEV identifies the CISA KEV catalog, which performs a full catalog import on cold start.
	SourceSlugCISAKEV = "cisa-kev"
)

var cronParser = cron.NewParser(
	cron.SecondOptional |
		cron.Minute |
		cron.Hour |
		cron.Dom |
		cron.Month |
		cron.Dow |
		cron.Descriptor,
)

// ValidateCronSchedule verifies that expr is a valid 5-field, 6-field (optional seconds),
// or descriptor (@hourly, @every 30m) cron expression accepted by Scheduler.
func ValidateCronSchedule(expr string) error {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil
	}
	if _, err := cronParser.Parse(trimmed); err != nil {
		return fmt.Errorf("%w: invalid cron schedule %q: %v", domain.ErrInvalidInput, trimmed, err)
	}
	return nil
}

// RunOptions customizes a single Collector execution.
type RunOptions struct {
	Since      *time.Time
	Until      *time.Time
	IsBackfill bool
}

// SchedulerDeps wires dependencies for the Collector Scheduler and execution engine.
type SchedulerDeps struct {
	Registry            *Registry
	Sources             domain.SourceRepository
	Runs                domain.CollectorRunRepository
	Pipeline            *ingest.Pipeline
	Logger              *slog.Logger
	Now                 func() time.Time
	DefaultBackfillDays int
}

// Scheduler orchestrates cron-driven, startup-backfill, and manual Collector executions
// with per-source fault isolation and panic recovery.
type Scheduler struct {
	registry            *Registry
	sources             domain.SourceRepository
	runs                domain.CollectorRunRepository
	pipeline            *ingest.Pipeline
	logger              *slog.Logger
	now                 func() time.Time
	defaultBackfillDays int

	mu          sync.Mutex
	cronEngine  *cron.Cron
	runCtx      context.Context
	cancel      context.CancelFunc
	started     bool
	inFlight    map[uuid.UUID]struct{}
	activeTasks sync.WaitGroup
}

// NewScheduler constructs a fault-isolated Collector Scheduler.
func NewScheduler(deps SchedulerDeps) *Scheduler {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	backfillDays := deps.DefaultBackfillDays
	if backfillDays <= 0 {
		backfillDays = DefaultBackfillDays
	}

	return &Scheduler{
		registry:            deps.Registry,
		sources:             deps.Sources,
		runs:                deps.Runs,
		pipeline:            deps.Pipeline,
		logger:              logger,
		now:                 nowFn,
		defaultBackfillDays: backfillDays,
		inFlight:            make(map[uuid.UUID]struct{}),
	}
}

// Start loads all enabled Sources with registered Collectors and starts the cron scheduler.
func (s *Scheduler) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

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

	if err := s.Reload(runCtx); err != nil {
		s.Stop()
		return err
	}
	return nil
}

// Reload refreshes cron schedules from the Sources repository without interrupting in-flight runs.
func (s *Scheduler) Reload(ctx context.Context) error {
	sources, err := s.ListEnabledSources(ctx)
	if err != nil {
		return fmt.Errorf("list enabled sources for scheduler: %w", err)
	}

	c := cron.New(cron.WithParser(cronParser))
	for _, src := range sources {
		if isNonAutomatedProtocol(src.Protocol) {
			continue
		}
		col, err := s.registry.ResolveForSource(src)
		if err != nil {
			s.logger.Debug("skipping source without registered collector during schedule load",
				"source", src.Slug, "protocol", src.Protocol, "error", err)
			continue
		}

		schedule := resolveScheduleCron(src, col)
		slug := src.Slug
		if _, err := c.AddFunc(schedule, func() {
			s.activeTasks.Add(1)
			defer s.activeTasks.Done()

			s.mu.Lock()
			jobCtx := s.runCtx
			s.mu.Unlock()
			if jobCtx == nil {
				jobCtx = context.Background()
			}
			if jobCtx.Err() != nil {
				return
			}

			if _, runErr := s.RunSource(jobCtx, slug, RunOptions{}); runErr != nil {
				if errors.Is(runErr, domain.ErrConflict) {
					s.logger.Info("skipping overlapping scheduled collector run", "source", slug)
					return
				}
				s.logger.Error("scheduled collector run failed", "source", slug, "error", runErr)
			}
		}); err != nil {
			s.logger.Error("invalid cron schedule for source; skipping",
				"source", src.Slug, "schedule", schedule, "error", err)
			continue
		}
	}

	c.Start()

	s.mu.Lock()
	oldCron := s.cronEngine
	s.cronEngine = c
	s.mu.Unlock()

	if oldCron != nil {
		oldCron.Stop()
	}
	return nil
}

// Stop halts the cron scheduler, cancels active run contexts, and waits for running tasks to complete.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	c := s.cronEngine
	s.cronEngine = nil
	s.started = false
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if c != nil {
		stopCtx := c.Stop()
		<-stopCtx.Done()
	}
	s.activeTasks.Wait()
}

// ListEnabledSources returns all enabled Sources across all pages.
func (s *Scheduler) ListEnabledSources(ctx context.Context) ([]*domain.Source, error) {
	enabled := true
	var all []*domain.Source
	page := 1
	for {
		batch, total, err := s.sources.List(ctx, domain.SourceFilter{
			Enabled: &enabled,
			Page:    domain.PageRequest{Page: page, PageSize: domain.MaxPageSize},
		})
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if int64(len(all)) >= total || len(batch) == 0 {
			break
		}
		page++
	}
	return all, nil
}

// StartupBackfill executes the cold-start backfill policy for enabled Sources that have an empty
// cursor_state and nil last_success_at:
//   - "cisa-kev": full catalog import (Since = time.Time{})
//   - all other sources: now - defaultBackfillDays (defaults to 90 days)
//
// Each eligible source executes in its own panic-recovered goroutine so a failing or panicking
// collector never impacts sibling collectors.
func (s *Scheduler) StartupBackfill(ctx context.Context, defaultBackfillDays int) []*domain.CollectorRun {
	if defaultBackfillDays <= 0 {
		defaultBackfillDays = s.defaultBackfillDays
	}

	sources, err := s.ListEnabledSources(ctx)
	if err != nil {
		s.logger.Error("startup backfill failed to list enabled sources", "error", err)
		return nil
	}

	now := s.now().UTC()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		runs []*domain.CollectorRun
	)

	for _, src := range sources {
		if isNonAutomatedProtocol(src.Protocol) {
			continue
		}
		if src.LastSuccessAt != nil || len(src.CursorState) > 0 {
			continue
		}
		if _, err := s.registry.ResolveForSource(src); err != nil {
			continue
		}

		opts := RunOptions{IsBackfill: true}
		if strings.EqualFold(src.Slug, SourceSlugCISAKEV) {
			// Full catalog import: zero Since/Until.
		} else {
			since := now.AddDate(0, 0, -defaultBackfillDays)
			until := now
			opts.Since = &since
			opts.Until = &until
		}

		slug := src.Slug
		wg.Add(1)
		go func(sourceSlug string, runOpts RunOptions) {
			defer wg.Done()
			run, runErr := s.RunSource(ctx, sourceSlug, runOpts)
			if runErr != nil {
				s.logger.Error("startup backfill collector run failed", "source", sourceSlug, "error", runErr)
			}
			if run != nil {
				mu.Lock()
				runs = append(runs, run)
				mu.Unlock()
			}
		}(slug, opts)
	}

	wg.Wait()
	return runs
}

// RunCycle executes one fault-isolated collection cycle concurrently across all enabled Sources
// that resolve to a registered Collector.
func (s *Scheduler) RunCycle(ctx context.Context) []*domain.CollectorRun {
	sources, err := s.ListEnabledSources(ctx)
	if err != nil {
		s.logger.Error("run cycle failed to list enabled sources", "error", err)
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		runs []*domain.CollectorRun
	)

	for _, src := range sources {
		if isNonAutomatedProtocol(src.Protocol) {
			continue
		}
		if _, err := s.registry.ResolveForSource(src); err != nil {
			continue
		}

		slug := src.Slug
		wg.Add(1)
		go func(sourceSlug string) {
			defer wg.Done()
			run, runErr := s.RunSource(ctx, sourceSlug, RunOptions{})
			if runErr != nil {
				s.logger.Error("collector cycle run failed", "source", sourceSlug, "error", runErr)
			}
			if run != nil {
				mu.Lock()
				runs = append(runs, run)
				mu.Unlock()
			}
		}(slug)
	}

	wg.Wait()
	return runs
}

// RunSourceRange executes a Collector for a specific [from, to] time range (typically used by CLI backfill).
func (s *Scheduler) RunSourceRange(ctx context.Context, slugOrID string, from, to time.Time, isBackfill bool) (*domain.CollectorRun, error) {
	opts := RunOptions{
		IsBackfill: isBackfill,
	}
	if !from.IsZero() {
		f := from.UTC()
		opts.Since = &f
	}
	if !to.IsZero() {
		t := to.UTC()
		opts.Until = &t
	}
	if opts.Since != nil && opts.Until != nil && opts.Since.After(*opts.Until) {
		return nil, fmt.Errorf("%w: from date must not be after to date", domain.ErrInvalidInput)
	}
	return s.RunSource(ctx, slugOrID, opts)
}

// RunSource executes a single Collector with panic recovery, run tracking, and cursor persistence.
// When the collector itself fails or panics, both the finalized failed CollectorRun and the error are returned.
func (s *Scheduler) RunSource(ctx context.Context, slugOrID string, opts RunOptions) (*domain.CollectorRun, error) {
	slugOrID = strings.TrimSpace(slugOrID)
	if slugOrID == "" {
		return nil, fmt.Errorf("%w: source slug or id is required", domain.ErrInvalidInput)
	}

	source, err := s.sources.GetByIDOrSlug(ctx, slugOrID)
	if err != nil {
		return nil, err
	}

	col, err := s.registry.ResolveForSource(source)
	if err != nil {
		return nil, err
	}

	if !s.acquireInFlight(source.ID) {
		return nil, fmt.Errorf("%w: collector %q is already running", domain.ErrConflict, source.Slug)
	}
	defer s.releaseInFlight(source.ID)

	return s.executeSource(ctx, source, col, opts)
}

func (s *Scheduler) executeSource(ctx context.Context, source *domain.Source, col Collector, opts RunOptions) (*domain.CollectorRun, error) {
	startedAt := s.now().UTC()
	run := &domain.CollectorRun{
		SourceID:   source.ID,
		SourceSlug: source.Slug,
		Status:     domain.CollectorRunRunning,
		StartedAt:  startedAt,
		IsBackfill: opts.IsBackfill,
	}
	if err := s.runs.Create(ctx, run); err != nil {
		return nil, fmt.Errorf("create collector_run for %q: %w", source.Slug, err)
	}

	req := FetchRequest{
		Cursor:     cloneAnyMap(source.CursorState),
		Config:     cloneAnyMap(source.Config),
		IsBackfill: opts.IsBackfill,
	}
	if opts.Since != nil && !opts.Since.IsZero() {
		req.Since = opts.Since.UTC()
	}
	if opts.Until != nil && !opts.Until.IsZero() {
		req.Until = opts.Until.UTC()
	}

	advisories, nextCursor, fetchErr := s.invokeFetchSafely(ctx, col, req)
	if fetchErr != nil {
		finishedAt := s.now().UTC()
		run.Status = domain.CollectorRunFailed
		run.ErrorMessage = fetchErr.Error()
		run.FinishedAt = &finishedAt

		if updErr := s.runs.Update(ctx, run); updErr != nil {
			s.logger.Error("failed to update failed collector_run", "source", source.Slug, "run_id", run.ID, "error", updErr)
		}
		// Preserve existing cursor_state and last_success_at while recording last_error.
		if srcErr := s.sources.UpdateCursorAndStatus(ctx, source.ID, cloneAnyMap(source.CursorState), nil, fetchErr.Error()); srcErr != nil {
			s.logger.Error("failed to persist source last_error", "source", source.Slug, "error", srcErr)
		}
		run.SourceSlug = source.Slug
		return run, fetchErr
	}

	run.ItemsFetched = len(advisories)
	var ingestErrs []error
	for _, adv := range advisories {
		if ctx.Err() != nil {
			ingestErrs = append(ingestErrs, ctx.Err())
			break
		}
		res, err := s.ingestItemSafely(ctx, source.ID, source.Slug, adv)
		if err != nil {
			ingestErrs = append(ingestErrs, fmt.Errorf("external_id=%q: %w", adv.ExternalID, err))
			continue
		}
		if res != nil && (res.Created || res.Updated) {
			run.ItemsUpserted++
		}
	}

	finishedAt := s.now().UTC()
	run.FinishedAt = &finishedAt

	var finalErr error
	switch {
	case len(ingestErrs) == 0:
		run.Status = domain.CollectorRunSucceeded
		run.ErrorMessage = ""

		effectiveCursor := cloneAnyMap(source.CursorState)
		if nextCursor != nil {
			effectiveCursor = cloneAnyMap(nextCursor)
		}
		if srcErr := s.sources.UpdateCursorAndStatus(ctx, source.ID, effectiveCursor, &finishedAt, ""); srcErr != nil {
			s.logger.Error("failed to advance source cursor_state", "source", source.Slug, "error", srcErr)
		}

	case len(advisories) > 0 && len(ingestErrs) < len(advisories):
		run.Status = domain.CollectorRunPartial
		run.ErrorMessage = fmt.Sprintf("%d/%d advisories failed ingestion: %v", len(ingestErrs), len(advisories), ingestErrs[0])
		// Keep previous cursor_state so failed items are retried on the next poll; record last_error.
		if srcErr := s.sources.UpdateCursorAndStatus(ctx, source.ID, cloneAnyMap(source.CursorState), nil, run.ErrorMessage); srcErr != nil {
			s.logger.Error("failed to persist partial source error", "source", source.Slug, "error", srcErr)
		}

	default:
		run.Status = domain.CollectorRunFailed
		run.ErrorMessage = fmt.Sprintf("all %d advisories failed ingestion: %v", len(ingestErrs), ingestErrs[0])
		finalErr = errors.New(run.ErrorMessage)
		if srcErr := s.sources.UpdateCursorAndStatus(ctx, source.ID, cloneAnyMap(source.CursorState), nil, run.ErrorMessage); srcErr != nil {
			s.logger.Error("failed to persist source failure error", "source", source.Slug, "error", srcErr)
		}
	}

	if updErr := s.runs.Update(ctx, run); updErr != nil {
		s.logger.Error("failed to finalize collector_run", "source", source.Slug, "run_id", run.ID, "error", updErr)
	}
	run.SourceSlug = source.Slug
	return run, finalErr
}

func (s *Scheduler) invokeFetchSafely(ctx context.Context, col Collector, req FetchRequest) (advisories []NormalizedAdvisory, nextCursor map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("collector panicked during Fetch",
				"source", col.Slug(),
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()))
			advisories = nil
			nextCursor = nil
			err = fmt.Errorf("collector %q panicked: %v", col.Slug(), r)
		}
	}()
	return col.Fetch(ctx, req)
}

func (s *Scheduler) ingestItemSafely(ctx context.Context, sourceID uuid.UUID, sourceSlug string, adv NormalizedAdvisory) (res *ingest.IngestResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("ingestion pipeline panicked on advisory",
				"source", sourceSlug,
				"external_id", adv.ExternalID,
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()))
			res = nil
			err = fmt.Errorf("ingest panicked: %v", r)
		}
	}()
	if s.pipeline == nil {
		return nil, errors.New("ingestion pipeline is not configured")
	}
	return s.pipeline.IngestAdvisory(ctx, ToIngestInput(sourceID, sourceSlug, adv))
}

func (s *Scheduler) acquireInFlight(sourceID uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.inFlight[sourceID]; busy {
		return false
	}
	s.inFlight[sourceID] = struct{}{}
	return true
}

func (s *Scheduler) releaseInFlight(sourceID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inFlight, sourceID)
}

func resolveScheduleCron(source *domain.Source, col Collector) string {
	if trimmed := strings.TrimSpace(source.ScheduleCron); trimmed != "" {
		return trimmed
	}
	if col != nil {
		if def := strings.TrimSpace(col.Metadata().DefaultCron); def != "" {
			return def
		}
	}
	return DefaultScheduleCron
}

func isNonAutomatedProtocol(protocol string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	return p == "manual" || p == "agent"
}

func cloneAnyMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if nested, ok := v.(map[string]any); ok {
			out[k] = cloneAnyMap(nested)
		} else {
			out[k] = v
		}
	}
	return out
}
