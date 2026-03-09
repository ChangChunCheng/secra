package notifier

import (
	"context"
	"encoding/json"
	"sort"
	"testing"

	"gitlab.com/jacky850509/secra/internal/model"
)

// mockNotifier is a test double that records every Send call and
// optionally delegates to a user-supplied function.
type mockNotifier struct {
	typeName string
	sendFunc func(ctx context.Context, opts SendOptions) error
	calls    []SendOptions
}

func newMockNotifier(typeName string) *mockNotifier {
	return &mockNotifier{typeName: typeName}
}

func (m *mockNotifier) Type() string                                    { return m.typeName }
func (m *mockNotifier) ValidateProviderConfig(_ json.RawMessage) error  { return nil }
func (m *mockNotifier) ValidateUserConfig(_ json.RawMessage) error      { return nil }
func (m *mockNotifier) Send(ctx context.Context, opts SendOptions) error {
	m.calls = append(m.calls, opts)
	if m.sendFunc != nil {
		return m.sendFunc(ctx, opts)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Test 1: Register a notifier and retrieve it by type.
// ---------------------------------------------------------------------------

func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewRegistry()
	mock := newMockNotifier("mock")
	r.Register(mock)

	got, err := r.Get("mock")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if got != mock {
		t.Fatalf("expected same instance; got %p, want %p", got, mock)
	}

	// Getting a non-existent type should return an error.
	_, err = r.Get("nonexistent")
	if err == nil {
		t.Fatal("expected error for non-existent type, got nil")
	}
}

// ---------------------------------------------------------------------------
// Test 2: Registering the same type twice should panic.
// ---------------------------------------------------------------------------

func TestRegistryPanicsOnDuplicate(t *testing.T) {
	r := NewRegistry()
	r.Register(newMockNotifier("dup"))

	defer func() {
		rec := recover()
		if rec == nil {
			t.Fatal("expected panic on duplicate registration, but did not panic")
		}
	}()

	r.Register(newMockNotifier("dup")) // should panic
}

// ---------------------------------------------------------------------------
// Test 3: Types() returns all registered type names.
// ---------------------------------------------------------------------------

func TestRegistryTypes(t *testing.T) {
	r := NewRegistry()
	names := []string{"alpha", "beta", "gamma"}
	for _, n := range names {
		r.Register(newMockNotifier(n))
	}

	got := r.Types()
	sort.Strings(got)
	sort.Strings(names)

	if len(got) != len(names) {
		t.Fatalf("expected %d types, got %d", len(names), len(got))
	}
	for i := range names {
		if got[i] != names[i] {
			t.Errorf("type[%d]: expected %q, got %q", i, names[i], got[i])
		}
	}
}

// ---------------------------------------------------------------------------
// Test 4: DefaultRegistry has all 7 built-in notifier types.
// ---------------------------------------------------------------------------

func TestDefaultRegistryHasAllTypes(t *testing.T) {
	r := DefaultRegistry()

	expected := []string{"email", "webhook", "slack", "discord", "telegram", "line", "teams"}
	types := r.Types()
	typeSet := make(map[string]bool, len(types))
	for _, tp := range types {
		typeSet[tp] = true
	}

	for _, e := range expected {
		if !typeSet[e] {
			t.Errorf("expected type %q to be registered in DefaultRegistry", e)
		}
	}

	if len(types) != len(expected) {
		t.Errorf("expected %d types, got %d: %v", len(expected), len(types), types)
	}
}

// ---------------------------------------------------------------------------
// Test 5: SendOptions struct fields are accessible and correct.
// ---------------------------------------------------------------------------

func TestSendOptionsStructure(t *testing.T) {
	severity := "HIGH"
	providerCfg := json.RawMessage(`{"api_key":"secret"}`)
	userCfg := json.RawMessage(`{"channel":"#alerts"}`)
	cves := []model.CVE{
		{
			ID:        "cve-001",
			SourceUID: "CVE-2025-1234",
			Title:     "Test Vulnerability",
			Severity:  &severity,
		},
	}

	opts := SendOptions{
		ProviderConfig: providerCfg,
		UserConfig:     userCfg,
		Subject:        "Security Alert",
		Body:           "A vulnerability was found.",
		CVEs:           cves,
	}

	if opts.Subject != "Security Alert" {
		t.Errorf("Subject: expected %q, got %q", "Security Alert", opts.Subject)
	}
	if opts.Body != "A vulnerability was found." {
		t.Errorf("Body: expected %q, got %q", "A vulnerability was found.", opts.Body)
	}
	if string(opts.ProviderConfig) != `{"api_key":"secret"}` {
		t.Errorf("ProviderConfig: unexpected value %s", opts.ProviderConfig)
	}
	if string(opts.UserConfig) != `{"channel":"#alerts"}` {
		t.Errorf("UserConfig: unexpected value %s", opts.UserConfig)
	}
	if len(opts.CVEs) != 1 {
		t.Fatalf("expected 1 CVE, got %d", len(opts.CVEs))
	}
	if opts.CVEs[0].SourceUID != "CVE-2025-1234" {
		t.Errorf("CVE SourceUID: expected %q, got %q", "CVE-2025-1234", opts.CVEs[0].SourceUID)
	}
	if *opts.CVEs[0].Severity != "HIGH" {
		t.Errorf("CVE Severity: expected %q, got %q", "HIGH", *opts.CVEs[0].Severity)
	}
}

// ---------------------------------------------------------------------------
// Test 6: mockNotifier records Send calls correctly.
// ---------------------------------------------------------------------------

func TestMockNotifierRecordsCalls(t *testing.T) {
	mock := newMockNotifier("test")
	ctx := context.Background()

	opts1 := SendOptions{Subject: "First"}
	opts2 := SendOptions{Subject: "Second"}

	if err := mock.Send(ctx, opts1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := mock.Send(ctx, opts2); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(mock.calls))
	}
	if mock.calls[0].Subject != "First" {
		t.Errorf("call[0] Subject: expected %q, got %q", "First", mock.calls[0].Subject)
	}
	if mock.calls[1].Subject != "Second" {
		t.Errorf("call[1] Subject: expected %q, got %q", "Second", mock.calls[1].Subject)
	}
}

// ---------------------------------------------------------------------------
// Test 7: mockNotifier delegates to sendFunc when set.
// ---------------------------------------------------------------------------

func TestMockNotifierCustomSendFunc(t *testing.T) {
	errWant := json.Unmarshal([]byte("bad"), nil) // any non-nil error
	mock := newMockNotifier("test")
	mock.sendFunc = func(_ context.Context, _ SendOptions) error {
		return errWant
	}

	err := mock.Send(context.Background(), SendOptions{})
	if err != errWant {
		t.Errorf("expected error %v, got %v", errWant, err)
	}
}

// ---------------------------------------------------------------------------
// Test 8: Registry Get is goroutine-safe (smoke test).
// ---------------------------------------------------------------------------

func TestRegistryConcurrentAccess(t *testing.T) {
	r := NewRegistry()
	r.Register(newMockNotifier("concurrent"))

	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			n, err := r.Get("concurrent")
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if n.Type() != "concurrent" {
				t.Errorf("unexpected type: %s", n.Type())
			}
		}()
	}
	for i := 0; i < 50; i++ {
		<-done
	}
}
