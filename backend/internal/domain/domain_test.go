package domain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnumsValidationAndSeverityRank(t *testing.T) {
	assert.True(t, OrgRoleAdmin.IsValid())
	assert.False(t, OrgRole("superadmin").IsValid())

	assert.True(t, TeamRoleLead.IsValid())
	assert.False(t, TeamRole("owner").IsValid())

	assert.True(t, ReviewStatusPendingReview.IsValid())
	assert.False(t, ReviewStatus("draft").IsValid())

	assert.True(t, MatchConfidenceConfirmedAffected.IsValid())
	assert.False(t, MatchConfidence("likely").IsValid())

	assert.True(t, TriageStatusInvestigating.IsValid())
	assert.False(t, TriageStatus("closed").IsValid())

	assert.Greater(t, SeverityCritical.Rank(), SeverityHigh.Rank())
	assert.Greater(t, SeverityHigh.Rank(), SeverityMedium.Rank())
	assert.Greater(t, SeverityMedium.Rank(), SeverityLow.Rank())
	assert.Greater(t, SeverityLow.Rank(), SeverityInfo.Rank())
	assert.Greater(t, SeverityInfo.Rank(), SeverityUnknown.Rank())
}

func TestPaginationNormalizeAndResult(t *testing.T) {
	req := PageRequest{Page: 0, PageSize: 500}.Normalize()
	assert.Equal(t, 1, req.Page)
	assert.Equal(t, MaxPageSize, req.PageSize)
	assert.Equal(t, 0, req.Offset())

	req2 := PageRequest{Page: 3, PageSize: 15}
	assert.Equal(t, 30, req2.Offset())
	assert.Equal(t, 15, req2.Limit())

	res := NewPageResult(req2, 46)
	assert.Equal(t, 3, res.Page)
	assert.Equal(t, 15, res.PageSize)
	assert.Equal(t, int64(46), res.TotalCount)
	assert.Equal(t, 4, res.TotalPages)
}

func TestInMemoryEventBus(t *testing.T) {
	bus := NewInMemoryEventBus()

	var received []DomainEvent
	bus.Subscribe(EventAdvisoryPublished, func(_ context.Context, ev DomainEvent) error {
		received = append(received, ev)
		return nil
	})
	bus.Subscribe(EventAdvisoryPublished, func(_ context.Context, _ DomainEvent) error {
		return errors.New("handler boom")
	})

	now := time.Now().UTC()
	ev := AdvisoryPublishedEvent{
		AdvisoryID: uuid.New(),
		SourceID:   uuid.New(),
		SourceSlug: "cisco",
		CVEIDs:     []string{"CVE-2026-0001"},
		Timestamp:  now,
	}

	err := bus.Publish(context.Background(), ev)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "handler boom")
	require.Len(t, received, 1)
	assert.Equal(t, EventAdvisoryPublished, received[0].EventType())
	assert.Equal(t, now, received[0].OccurredAt())
}
