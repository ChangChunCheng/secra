package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLINEValidateConfigs(t *testing.T) {
	ln := &LINENotifier{}

	if err := ln.ValidateProviderConfig([]byte(`{"channel_access_token":"tok"}`)); err != nil {
		t.Fatalf("valid provider config should pass: %v", err)
	}
	if err := ln.ValidateProviderConfig([]byte(`{"channel_access_token":""}`)); err == nil {
		t.Fatal("empty channel_access_token should fail")
	}

	if err := ln.ValidateUserConfig([]byte(`{"user_id":"U123"}`)); err != nil {
		t.Fatalf("valid user config should pass: %v", err)
	}
	if err := ln.ValidateUserConfig([]byte(`{"user_id":""}`)); err == nil {
		t.Fatal("empty user_id should fail")
	}
}

func TestLINESendPostsExpectedPayload(t *testing.T) {
	var capturedPath, capturedAuth string
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		capturedAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := lineAPIBase
	lineAPIBase = srv.URL
	t.Cleanup(func() { lineAPIBase = orig })

	ln := &LINENotifier{}
	err := ln.Send(context.Background(), SendOptions{
		ProviderConfig: []byte(`{"channel_access_token":"tok"}`),
		UserConfig:     []byte(`{"user_id":"U123"}`),
		Subject:        "Hello",
		Body:           "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if capturedPath != "/v2/bot/message/push" {
		t.Fatalf("unexpected path: %q", capturedPath)
	}
	if capturedAuth != "Bearer tok" {
		t.Fatalf("unexpected Authorization header: %q", capturedAuth)
	}
	if to, _ := captured["to"].(string); to != "U123" {
		t.Fatalf("expected to=U123, got %q", to)
	}
	msgs, ok := captured["messages"].([]any)
	if !ok || len(msgs) == 0 {
		t.Fatalf("expected messages array, got %+v", captured)
	}
	first, ok := msgs[0].(map[string]any)
	if !ok {
		t.Fatalf("expected message object, got %T", msgs[0])
	}
	if first["type"] != "text" {
		t.Fatalf("expected type=text, got %v", first["type"])
	}
	text, _ := first["text"].(string)
	if !strings.Contains(text, "Hello") || !strings.Contains(text, "World") {
		t.Fatalf("expected subject+body in text, got %q", text)
	}
}

func TestLINESendNon200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	orig := lineAPIBase
	lineAPIBase = srv.URL
	t.Cleanup(func() { lineAPIBase = orig })

	ln := &LINENotifier{}
	err := ln.Send(context.Background(), SendOptions{
		ProviderConfig: []byte(`{"channel_access_token":"tok"}`),
		UserConfig:     []byte(`{"user_id":"U123"}`),
		Subject:        "x",
		Body:           "y",
	})
	if err == nil {
		t.Fatal("expected non-200 to surface as error")
	}
}
