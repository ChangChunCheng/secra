package backfill_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/cmd/cli/backfill"
	"github.com/ChangChunCheng/secra/internal/domain"
)

type rangeCall struct {
	slug       string
	from       time.Time
	to         time.Time
	isBackfill bool
}

type mockBackfillRunner struct {
	sources []*domain.Source
	calls   []rangeCall
	runFn   func(ctx context.Context, slugOrID string, from, to time.Time, isBackfill bool) (*domain.CollectorRun, error)
}

func (m *mockBackfillRunner) ListEnabledSources(_ context.Context) ([]*domain.Source, error) {
	return m.sources, nil
}

func (m *mockBackfillRunner) RunSourceRange(ctx context.Context, slugOrID string, from, to time.Time, isBackfill bool) (*domain.CollectorRun, error) {
	m.calls = append(m.calls, rangeCall{
		slug:       slugOrID,
		from:       from,
		to:         to,
		isBackfill: isBackfill,
	})
	if m.runFn != nil {
		return m.runFn(ctx, slugOrID, from, to, isBackfill)
	}
	return &domain.CollectorRun{
		ID:            uuid.New(),
		SourceID:      uuid.New(),
		SourceSlug:    slugOrID,
		Status:        domain.CollectorRunSucceeded,
		ItemsFetched:  12,
		ItemsUpserted: 9,
		IsBackfill:    isBackfill,
	}, nil
}

func TestBackfillCommand_SingleSourceWithDateRange(t *testing.T) {
	mockRunner := &mockBackfillRunner{}
	factory := func(_ context.Context) (backfill.BackfillRunner, func(), error) {
		return mockRunner, func() {}, nil
	}

	cmd := backfill.NewBackfillCommand(factory)
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stdout)
	cmd.SetArgs([]string{"--source", "nvd", "--from", "2026-01-01", "--to", "2026-03-31"})

	require.NoError(t, cmd.Execute())

	require.Len(t, mockRunner.calls, 1)
	call := mockRunner.calls[0]
	assert.Equal(t, "nvd", call.slug)
	assert.True(t, call.isBackfill)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), call.from)
	assert.Equal(t, time.Date(2026, 3, 31, 23, 59, 59, 0, time.UTC), call.to)

	out := stdout.String()
	assert.Contains(t, out, "nvd")
	assert.Contains(t, out, "succeeded")
	assert.Contains(t, out, "Summary: sources=1 succeeded=1 partial=0 failed=0 fetched=12 upserted=9")
}

func TestBackfillCommand_AllSourcesWithPartialFailure(t *testing.T) {
	mockRunner := &mockBackfillRunner{
		sources: []*domain.Source{
			{Slug: "nvd", Protocol: "nvd_api_v2", Enabled: true},
			{Slug: "fortinet", Protocol: "rss", Enabled: true},
			{Slug: "manual", Protocol: "manual", Enabled: true},
			{Slug: "agent", Protocol: "agent", Enabled: true},
		},
		runFn: func(_ context.Context, slugOrID string, _, _ time.Time, isBackfill bool) (*domain.CollectorRun, error) {
			if slugOrID == "fortinet" {
				return &domain.CollectorRun{
					SourceSlug:   "fortinet",
					Status:       domain.CollectorRunFailed,
					ErrorMessage: "upstream 503",
					IsBackfill:   isBackfill,
				}, errors.New("upstream 503")
			}
			return &domain.CollectorRun{
				SourceSlug:    slugOrID,
				Status:        domain.CollectorRunSucceeded,
				ItemsFetched:  4,
				ItemsUpserted: 4,
				IsBackfill:    isBackfill,
			}, nil
		},
	}

	factory := func(_ context.Context) (backfill.BackfillRunner, func(), error) {
		return mockRunner, nil, nil
	}

	cmd := backfill.NewBackfillCommand(factory)
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stdout)
	cmd.SetArgs([]string{"--all", "--from", "2026-02-01", "--to", "2026-02-15"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 failed source(s)")

	// manual and agent must have been excluded automatically.
	require.Len(t, mockRunner.calls, 2)
	assert.Equal(t, "nvd", mockRunner.calls[0].slug)
	assert.Equal(t, "fortinet", mockRunner.calls[1].slug)

	out := stdout.String()
	assert.Contains(t, out, "upstream 503")
	assert.Contains(t, out, "Summary: sources=2 succeeded=1 partial=0 failed=1 fetched=4 upserted=4")
}

func TestBackfillCommand_ValidationErrors(t *testing.T) {
	factory := func(_ context.Context) (backfill.BackfillRunner, func(), error) {
		return &mockBackfillRunner{}, nil, nil
	}

	tests := []struct {
		name string
		args []string
	}{
		{name: "missing source and all", args: []string{"--from", "2026-01-01"}},
		{name: "both source and all", args: []string{"--source", "nvd", "--all"}},
		{name: "invalid from format", args: []string{"--source", "nvd", "--from", "2026/01/01"}},
		{name: "invalid to format", args: []string{"--source", "nvd", "--from", "2026-01-01", "--to", "03-31-2026"}},
		{name: "to without from", args: []string{"--source", "nvd", "--to", "2026-03-31"}},
		{name: "from after to", args: []string{"--source", "nvd", "--from", "2026-04-01", "--to", "2026-03-01"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := backfill.NewBackfillCommand(factory)
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetErr(&buf)
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			require.ErrorIs(t, err, domain.ErrInvalidInput)
		})
	}
}
