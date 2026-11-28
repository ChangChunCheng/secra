package domain

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

// EventType identifies an in-process domain event topic.
type EventType string

const (
	EventAdvisoryPublished    EventType = "advisory.published"
	EventVulnerabilityUpdated EventType = "vulnerability.updated"
	EventAssetChanged         EventType = "asset.changed"
)

// DomainEvent is the interface satisfied by all in-process domain events.
type DomainEvent interface {
	EventType() EventType
	OccurredAt() time.Time
}

// AdvisoryPublishedEvent fires when a new or updated Advisory becomes published.
type AdvisoryPublishedEvent struct {
	AdvisoryID uuid.UUID
	SourceID   uuid.UUID
	SourceSlug string
	CVEIDs     []string
	IsPreCVE   bool
	Timestamp  time.Time
}

func (e AdvisoryPublishedEvent) EventType() EventType  { return EventAdvisoryPublished }
func (e AdvisoryPublishedEvent) OccurredAt() time.Time { return e.Timestamp }

// VulnerabilityUpdatedEvent fires after canonical recomputation updates a Vulnerability.
type VulnerabilityUpdatedEvent struct {
	VulnerabilityID uuid.UUID
	CVEID           string
	SeverityChanged bool
	KEVAdded        bool
	Timestamp       time.Time
}

func (e VulnerabilityUpdatedEvent) EventType() EventType  { return EventVulnerabilityUpdated }
func (e VulnerabilityUpdatedEvent) OccurredAt() time.Time { return e.Timestamp }

// AssetChangedEvent fires when a Team's Asset inventory is created, updated, deleted, or imported.
type AssetChangedEvent struct {
	TeamID    uuid.UUID
	AssetID   uuid.UUID
	Operation string // "created", "updated", "deleted", "imported"
	Timestamp time.Time
}

func (e AssetChangedEvent) EventType() EventType  { return EventAssetChanged }
func (e AssetChangedEvent) OccurredAt() time.Time { return e.Timestamp }

// EventHandler processes a published DomainEvent.
type EventHandler func(ctx context.Context, event DomainEvent) error

// EventBus decouples ingestion, exposure matching, and alert evaluation in-process.
type EventBus interface {
	Publish(ctx context.Context, event DomainEvent) error
	Subscribe(eventType EventType, handler EventHandler)
}

// InMemoryEventBus is a thread-safe synchronous in-process EventBus implementation.
type InMemoryEventBus struct {
	mu       sync.RWMutex
	handlers map[EventType][]EventHandler
}

// NewInMemoryEventBus creates a ready-to-use InMemoryEventBus.
func NewInMemoryEventBus() *InMemoryEventBus {
	return &InMemoryEventBus{
		handlers: make(map[EventType][]EventHandler),
	}
}

// Subscribe registers a handler for the given EventType.
func (b *InMemoryEventBus) Subscribe(eventType EventType, handler EventHandler) {
	if handler == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventType] = append(b.handlers[eventType], handler)
}

// Publish dispatches an event to all registered subscribers and aggregates any errors.
func (b *InMemoryEventBus) Publish(ctx context.Context, event DomainEvent) error {
	if event == nil {
		return nil
	}
	b.mu.RLock()
	subs := make([]EventHandler, len(b.handlers[event.EventType()]))
	copy(subs, b.handlers[event.EventType()])
	b.mu.RUnlock()

	var errs []error
	for _, h := range subs {
		if err := h(ctx, event); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
