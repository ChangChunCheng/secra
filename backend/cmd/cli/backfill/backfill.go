package backfill

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
)

const dateLayout = "2006-01-02"

// BackfillRunner executes historical Collector backfill runs against one or all Sources.
// *collector.Scheduler satisfies this interface directly.
type BackfillRunner interface {
	ListEnabledSources(ctx context.Context) ([]*domain.Source, error)
	RunSourceRange(ctx context.Context, slugOrID string, from, to time.Time, isBackfill bool) (*domain.CollectorRun, error)
}

// RunnerFactory constructs a BackfillRunner and returns a cleanup callback.
type RunnerFactory func(ctx context.Context) (BackfillRunner, func(), error)

type backfillOutcome struct {
	SourceSlug    string
	Status        domain.CollectorRunStatus
	ItemsFetched  int
	ItemsUpserted int
	ErrorMessage  string
}

// NewBackfillCommand constructs the `secra backfill` CLI subcommand:
//
//	secra backfill --source <slug> --from YYYY-MM-DD --to YYYY-MM-DD
//	secra backfill --all --from YYYY-MM-DD --to YYYY-MM-DD
func NewBackfillCommand(runnerFactory RunnerFactory) *cobra.Command {
	var (
		sourceSlug string
		allSources bool
		fromStr    string
		toStr      string
		days       int
	)

	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Run historical backfill for one or all configured Collector Sources",
		Long: "Run historical Advisory backfill against a specific Source (--source <slug>) or all enabled Sources (--all) " +
			"within an explicit YYYY-MM-DD date range (--from / --to) or rolling day window (--days).",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			sourceSlug = strings.TrimSpace(sourceSlug)
			if sourceSlug == "" && !allSources {
				return fmt.Errorf("%w: either --source <slug> or --all is required", domain.ErrInvalidInput)
			}
			if sourceSlug != "" && allSources {
				return fmt.Errorf("%w: --source and --all cannot be used together", domain.ErrInvalidInput)
			}

			fromTime, toTime, err := resolveDateRange(fromStr, toStr, days, time.Now().UTC())
			if err != nil {
				return err
			}

			if runnerFactory == nil {
				return fmt.Errorf("%w: backfill runner factory is not configured", domain.ErrInvalidInput)
			}

			runner, cleanup, err := runnerFactory(ctx)
			if err != nil {
				return fmt.Errorf("initialize backfill runner: %w", err)
			}
			if cleanup != nil {
				defer cleanup()
			}

			targets, err := resolveTargets(ctx, runner, sourceSlug, allSources)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No enabled automated Sources found to backfill.")
				return nil
			}

			outcomes := make([]backfillOutcome, 0, len(targets))
			var (
				succeededCount int
				partialCount   int
				failedCount    int
				totalFetched   int
				totalUpserted  int
			)

			for _, slug := range targets {
				run, runErr := runner.RunSourceRange(ctx, slug, fromTime, toTime, true)
				outcome := backfillOutcome{SourceSlug: slug}
				if run != nil {
					if run.SourceSlug != "" {
						outcome.SourceSlug = run.SourceSlug
					}
					outcome.Status = run.Status
					outcome.ItemsFetched = run.ItemsFetched
					outcome.ItemsUpserted = run.ItemsUpserted
					outcome.ErrorMessage = run.ErrorMessage
				}
				if runErr != nil {
					if outcome.Status == "" {
						outcome.Status = domain.CollectorRunFailed
					}
					if outcome.ErrorMessage == "" {
						outcome.ErrorMessage = runErr.Error()
					}
				}

				switch outcome.Status {
				case domain.CollectorRunSucceeded:
					succeededCount++
				case domain.CollectorRunPartial:
					partialCount++
				default:
					failedCount++
				}
				totalFetched += outcome.ItemsFetched
				totalUpserted += outcome.ItemsUpserted
				outcomes = append(outcomes, outcome)
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Backfill window: %s to %s\n",
				fromTime.UTC().Format(time.RFC3339),
				toTime.UTC().Format(time.RFC3339),
			)

			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "SOURCE\tSTATUS\tFETCHED\tUPSERTED\tERROR")
			for _, o := range outcomes {
				errCell := o.ErrorMessage
				if errCell == "" {
					errCell = "-"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n",
					o.SourceSlug, o.Status, o.ItemsFetched, o.ItemsUpserted, errCell)
			}
			_ = tw.Flush()

			_, _ = fmt.Fprintf(out, "Summary: sources=%d succeeded=%d partial=%d failed=%d fetched=%d upserted=%d\n",
				len(outcomes), succeededCount, partialCount, failedCount, totalFetched, totalUpserted)

			if failedCount > 0 {
				return fmt.Errorf("backfill completed with %d failed source(s)", failedCount)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&sourceSlug, "source", "", "Source slug or UUID to backfill (e.g., nvd, cisa-kev, cisco)")
	cmd.Flags().BoolVar(&allSources, "all", false, "Backfill all enabled automated Sources")
	cmd.Flags().StringVar(&fromStr, "from", "", "Inclusive start date in YYYY-MM-DD format (UTC)")
	cmd.Flags().StringVar(&toStr, "to", "", "Inclusive end date in YYYY-MM-DD format (UTC, defaults to today when --from is set)")
	cmd.Flags().IntVar(&days, "days", collector.DefaultBackfillDays, "Rolling day window when --from is omitted")
	return cmd
}

func resolveDateRange(fromStr, toStr string, days int, now time.Time) (time.Time, time.Time, error) {
	fromStr = strings.TrimSpace(fromStr)
	toStr = strings.TrimSpace(toStr)

	if fromStr == "" && toStr == "" {
		if days <= 0 {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: --days must be positive", domain.ErrInvalidInput)
		}
		to := now.UTC()
		from := to.AddDate(0, 0, -days)
		return from, to, nil
	}

	if fromStr == "" && toStr != "" {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: --from is required when --to is specified", domain.ErrInvalidInput)
	}

	fromDate, err := time.Parse(dateLayout, fromStr)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid --from date %q (expected YYYY-MM-DD)", domain.ErrInvalidInput, fromStr)
	}
	from := time.Date(fromDate.Year(), fromDate.Month(), fromDate.Day(), 0, 0, 0, 0, time.UTC)

	var to time.Time
	if toStr == "" {
		to = time.Date(now.Year(), now.Month(), now.Day(), 23, 59, 59, 0, time.UTC)
	} else {
		toDate, err := time.Parse(dateLayout, toStr)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid --to date %q (expected YYYY-MM-DD)", domain.ErrInvalidInput, toStr)
		}
		to = time.Date(toDate.Year(), toDate.Month(), toDate.Day(), 23, 59, 59, 0, time.UTC)
	}

	if from.After(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: --from (%s) must not be after --to (%s)", domain.ErrInvalidInput, fromStr, toStr)
	}

	return from, to, nil
}

func resolveTargets(ctx context.Context, runner BackfillRunner, sourceSlug string, allSources bool) ([]string, error) {
	if !allSources {
		return []string{sourceSlug}, nil
	}
	sources, err := runner.ListEnabledSources(ctx)
	if err != nil {
		return nil, fmt.Errorf("list enabled sources: %w", err)
	}
	targets := make([]string, 0, len(sources))
	for _, s := range sources {
		if s == nil {
			continue
		}
		p := strings.ToLower(strings.TrimSpace(s.Protocol))
		if p == "manual" || p == "agent" {
			continue
		}
		targets = append(targets, s.Slug)
	}
	return targets, nil
}
