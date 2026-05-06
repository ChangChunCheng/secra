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

func TestTelegramValidateConfigs(t *testing.T) {
	tn := &TelegramNotifier{}

	if err := tn.ValidateProviderConfig([]byte(`{"bot_token":"abc"}`)); err != nil {
		t.Fatalf("valid provider config should pass: %v", err)
	}
	if err := tn.ValidateProviderConfig([]byte(`{"bot_token":""}`)); err == nil {
		t.Fatal("empty bot_token should fail")
	}

	if err := tn.ValidateUserConfig([]byte(`{"chat_id":"123"}`)); err != nil {
		t.Fatalf("valid user config should pass: %v", err)
	}
	if err := tn.ValidateUserConfig([]byte(`{"chat_id":""}`)); err == nil {
		t.Fatal("empty chat_id should fail")
	}
}

func TestTelegramSendPostsExpectedPayload(t *testing.T) {
	var capturedPath string
	var captured map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := telegramAPIBase
	telegramAPIBase = srv.URL
	t.Cleanup(func() { telegramAPIBase = orig })

	tn := &TelegramNotifier{}
	err := tn.Send(context.Background(), SendOptions{
		ProviderConfig: []byte(`{"bot_token":"abc"}`),
		UserConfig:     []byte(`{"chat_id":"123"}`),
		Subject:        "Hello",
		Body:           "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if capturedPath != "/botabc/sendMessage" {
		t.Fatalf("unexpected path: %q", capturedPath)
	}
	if captured["chat_id"] != "123" {
		t.Fatalf("expected chat_id=123, got %q", captured["chat_id"])
	}
	if captured["parse_mode"] == "" {
		t.Fatalf("expected parse_mode to be set, got empty")
	}
	text := captured["text"]
	if !strings.Contains(text, "Hello") || !strings.Contains(text, "World") {
		t.Fatalf("expected subject+body in text, got %q", text)
	}
}

func TestTelegramSendNon200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	orig := telegramAPIBase
	telegramAPIBase = srv.URL
	t.Cleanup(func() { telegramAPIBase = orig })

	tn := &TelegramNotifier{}
	err := tn.Send(context.Background(), SendOptions{
		ProviderConfig: []byte(`{"bot_token":"abc"}`),
		UserConfig:     []byte(`{"chat_id":"123"}`),
		Subject:        "x",
		Body:           "y",
	})
	if err == nil {
		t.Fatal("expected non-200 to surface as error")
	}
}
