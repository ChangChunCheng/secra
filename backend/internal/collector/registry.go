package collector

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// Registry is a thread-safe directory of statically registered built-in Collectors
// and dynamic protocol factories (e.g., "csaf_2_0", "rss", "atom") for user-created Sources.
type Registry struct {
	mu         sync.RWMutex
	collectors map[string]Collector
	factories  map[string]DynamicCollectorFactory
}

// NewRegistry creates an empty thread-safe Collector Registry.
func NewRegistry() *Registry {
	return &Registry{
		collectors: make(map[string]Collector),
		factories:  make(map[string]DynamicCollectorFactory),
	}
}

// Register registers a built-in or static Collector keyed by its normalized slug.
func (r *Registry) Register(c Collector) error {
	if c == nil {
		return fmt.Errorf("%w: collector must not be nil", domain.ErrInvalidInput)
	}
	slug := normalizeRegistryKey(c.Slug())
	if slug == "" {
		return fmt.Errorf("%w: collector slug must not be empty", domain.ErrInvalidInput)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.collectors[slug]; exists {
		return fmt.Errorf("%w: collector %q is already registered", domain.ErrConflict, slug)
	}
	r.collectors[slug] = c
	return nil
}

// MustRegister registers a Collector and panics if registration fails (convenient for startup wiring).
func (r *Registry) MustRegister(c Collector) {
	if err := r.Register(c); err != nil {
		panic(err)
	}
}

// RegisterFactory registers a DynamicCollectorFactory for a feed protocol (such as "csaf_2_0", "rss", "atom").
// Re-registering an existing protocol replaces the previous factory.
func (r *Registry) RegisterFactory(protocol string, factory DynamicCollectorFactory) error {
	key := normalizeRegistryKey(protocol)
	if key == "" {
		return fmt.Errorf("%w: protocol must not be empty", domain.ErrInvalidInput)
	}
	if factory == nil {
		return fmt.Errorf("%w: dynamic collector factory must not be nil", domain.ErrInvalidInput)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.factories[key] = factory
	return nil
}

// Get retrieves a statically registered Collector by slug.
func (r *Registry) Get(slug string) (Collector, bool) {
	key := normalizeRegistryKey(slug)
	if key == "" {
		return nil, false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.collectors[key]
	return c, ok
}

// ResolveForSource resolves the Collector for a database Source:
//  1. Returns a statically registered Collector matching source.Slug if present.
//  2. Otherwise instantiates a dynamic Collector via the registered factory for source.Protocol.
//  3. Returns domain.ErrNotFound if neither matches.
func (r *Registry) ResolveForSource(source *domain.Source) (Collector, error) {
	if source == nil {
		return nil, fmt.Errorf("%w: source must not be nil", domain.ErrInvalidInput)
	}

	slugKey := normalizeRegistryKey(source.Slug)
	protoKey := normalizeRegistryKey(source.Protocol)

	r.mu.RLock()
	if c, ok := r.collectors[slugKey]; ok {
		r.mu.RUnlock()
		return c, nil
	}
	factory, hasFactory := r.factories[protoKey]
	r.mu.RUnlock()

	if hasFactory {
		col, err := factory(source)
		if err != nil {
			return nil, fmt.Errorf("instantiate dynamic collector for source %q (protocol %q): %w", source.Slug, source.Protocol, err)
		}
		if col == nil {
			return nil, fmt.Errorf("dynamic collector factory for protocol %q returned nil", source.Protocol)
		}
		return col, nil
	}

	return nil, fmt.Errorf("%w: no collector registered for source %q (protocol %q)", domain.ErrNotFound, source.Slug, source.Protocol)
}

// HasProtocolFactory reports whether a DynamicCollectorFactory is registered for protocol.
func (r *Registry) HasProtocolFactory(protocol string) bool {
	key := normalizeRegistryKey(protocol)
	if key == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.factories[key]
	return ok
}

// List returns all statically registered Collectors sorted deterministically by slug.
func (r *Registry) List() []Collector {
	r.mu.RLock()
	slugs := make([]string, 0, len(r.collectors))
	for slug := range r.collectors {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)

	out := make([]Collector, 0, len(slugs))
	for _, slug := range slugs {
		out = append(out, r.collectors[slug])
	}
	r.mu.RUnlock()
	return out
}

func normalizeRegistryKey(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}
