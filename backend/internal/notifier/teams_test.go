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

func TestTeamsValidateUserConfig(t *testing.T) {
	tn := &TeamsNotifier{}

	if err := tn.ValidateUserConfig([]byte(`{"webhook_url":"https://outlook.office.com/webhook/abc"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := tn.ValidateUserConfig([]byte(`{"webhook_url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := tn.ValidateUserConfig([]byte(`{"not_json`)); err == nil {
		t.Fatal("malformed json should fail")
	}
}

func TestTeamsSendPostsAdaptiveCard(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tn := &TeamsNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := tn.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "MySubject",
		Body:       "MyBody",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	atts, ok := captured["attachments"].([]any)
	if !ok || len(atts) == 0 {
		t.Fatalf("expected attachments array, got %+v", captured)
	}
	first, ok := atts[0].(map[string]any)
	if !ok {
		t.Fatalf("expected attachment object, got %T", atts[0])
	}
	content, ok := first["content"].(map[string]any)
	if !ok {
		t.Fatalf("expected content object, got %+v", first)
	}
	bodyArr, ok := content["body"].([]any)
	if !ok {
		t.Fatalf("expected body array, got %+v", content)
	}

	var foundSubject, foundBody bool
	for _, b := range bodyArr {
		blk, ok := b.(map[string]any)
		if !ok {
			continue
		}
		txt, _ := blk["text"].(string)
		if strings.Contains(txt, "MySubject") {
			foundSubject = true
		}
		if strings.Contains(txt, "MyBody") {
			foundBody = true
		}
	}
	if !foundSubject || !foundBody {
		t.Fatalf("expected subject and body in adaptive card body blocks, got %+v", bodyArr)
	}
}

func TestTeamsSendNon2xxErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	tn := &TeamsNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := tn.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"})
	if err == nil {
		t.Fatal("expected non-2xx to surface as error")
	}
}
