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

func TestSlackValidateUserConfig(t *testing.T) {
	s := &SlackNotifier{}

	if err := s.ValidateUserConfig([]byte(`{"webhook_url":"https://hooks.slack.com/services/T/B/x"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := s.ValidateUserConfig([]byte(`{"webhook_url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := s.ValidateUserConfig([]byte(`{"webhook_url":"https://evil.com/x"}`)); err == nil {
		t.Fatal("non-slack host should fail")
	}
}

func TestSlackSendPostsExpectedPayload(t *testing.T) {
	var captured slackPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := &SlackNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := s.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "Hello",
		Body:       "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if !strings.Contains(captured.Text, "Hello") || !strings.Contains(captured.Text, "World") {
		t.Fatalf("unexpected payload: %+v", captured)
	}
}

func TestSlackSendNon200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	s := &SlackNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := s.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"})
	if err == nil {
		t.Fatal("expected non-200 to surface as error")
	}
}
