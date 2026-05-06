package notifier

import (
	"encoding/json"
	"testing"
)

func TestBuildEmailUserConfigJSON(t *testing.T) {
	got, err := BuildEmailUserConfigJSON("user@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var parsed map[string]string
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["to"] != "user@example.com" {
		t.Fatalf("expected to=user@example.com, got %q", parsed["to"])
	}
}
