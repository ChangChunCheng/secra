package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebhookValidateUserConfig(t *testing.T) {
	w := &WebhookNotifier{}

	if err := w.ValidateUserConfig([]byte(`{"url":"https://example.com/hook"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := w.ValidateUserConfig([]byte(`{"url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := w.ValidateUserConfig([]byte(`{not json`)); err == nil {
		t.Fatal("malformed json should fail")
	}
}

func TestWebhookSendIncludesSecretHeader(t *testing.T) {
	var capturedHeader string
	var captured webhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeader = r.Header.Get("X-Webhook-Secret")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wn := &WebhookNotifier{}
	cfg := []byte(`{"url":"` + srv.URL + `","secret_header":"X-Webhook-Secret","secret_value":"s3cret"}`)
	err := wn.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "Hello",
		Body:       "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if capturedHeader != "s3cret" {
		t.Fatalf("expected X-Webhook-Secret=s3cret, got %q", capturedHeader)
	}
	if captured.Subject != "Hello" || captured.Body != "World" {
		t.Fatalf("unexpected subject/body: %+v", captured)
	}
	if captured.CVECount != 0 {
		t.Fatalf("expected cve_count=0, got %d", captured.CVECount)
	}
}

func TestWebhookSendOmitsHeaderWhenBlank(t *testing.T) {
	var seen bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["X-Webhook-Secret"]; ok {
			seen = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wn := &WebhookNotifier{}
	cfg := []byte(`{"url":"` + srv.URL + `"}`)
	err := wn.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "x",
		Body:       "y",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if seen {
		t.Fatal("expected no X-Webhook-Secret header when blank")
	}
}

func TestWebhookSendNon2xxErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	wn := &WebhookNotifier{}
	cfg := []byte(`{"url":"` + srv.URL + `"}`)
	err := wn.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"})
	if err == nil {
		t.Fatal("expected non-2xx to surface as error")
	}
}
