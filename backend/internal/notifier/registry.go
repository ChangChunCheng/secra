package notifier

import (
	"fmt"
	"sync"
)

type Registry struct {
	mu        sync.RWMutex
	notifiers map[string]Notifier
}

func NewRegistry() *Registry {
	return &Registry{notifiers: make(map[string]Notifier)}
}

func (r *Registry) Register(n Notifier) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.notifiers[n.Type()]; exists {
		panic(fmt.Sprintf("notifier type %q already registered", n.Type()))
	}
	r.notifiers[n.Type()] = n
}

func (r *Registry) Get(providerType string) (Notifier, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.notifiers[providerType]
	if !ok {
		return nil, fmt.Errorf("notifier type %q not registered", providerType)
	}
	return n, nil
}

func (r *Registry) Types() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	types := make([]string, 0, len(r.notifiers))
	for t := range r.notifiers {
		types = append(types, t)
	}
	return types
}
