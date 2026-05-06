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

func TestDiscordValidateUserConfig(t *testing.T) {
	d := &DiscordNotifier{}

	if err := d.ValidateUserConfig([]byte(`{"webhook_url":"https://discord.com/api/webhooks/123/abc"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := d.ValidateUserConfig([]byte(`{"webhook_url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := d.ValidateUserConfig([]byte(`{"webhook_url":"https://evil.com/x"}`)); err == nil {
		t.Fatal("non-discord host should fail")
	}
}

func TestDiscordSendPostsExpectedPayload(t *testing.T) {
	var captured map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	d := &DiscordNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := d.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "Hello",
		Body:       "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	content, ok := captured["content"]
	if !ok {
		t.Fatalf("expected content field in payload, got %+v", captured)
	}
	if !strings.Contains(content, "**Hello**") || !strings.Contains(content, "World") {
		t.Fatalf("unexpected discord content: %q", content)
	}
}

func TestDiscordSendNon2xxErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	d := &DiscordNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := d.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"})
	if err == nil {
		t.Fatal("expected non-2xx to surface as error")
	}
}
