package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

var _ Notifier = (*WebhookNotifier)(nil)
var _ ConfigDescriber = (*WebhookNotifier)(nil)

type WebhookNotifier struct{}

type WebhookUserConfig struct {
	URL         string `json:"url"`
	SecretHeader string `json:"secret_header"`
	SecretValue  string `json:"secret_value"`
}

type webhookCVE struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Severity *string `json:"severity"`
}

type webhookPayload struct {
	Subject  string       `json:"subject"`
	Body     string       `json:"body"`
	CVECount int          `json:"cve_count"`
	CVEs     []webhookCVE `json:"cves"`
}

func (w *WebhookNotifier) Type() string { return "webhook" }

func (w *WebhookNotifier) ProviderConfigFields() []ConfigField {
	return nil
}

func (w *WebhookNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "url", Label: "Webhook URL", Type: "url", Required: true,
			Description: "Endpoint that will receive a POST with subject, body, and matching CVEs."},
		{Key: "secret_header", Label: "Secret Header Name", Type: "text", Required: false,
			Placeholder: "X-Webhook-Secret",
			Description: "Optional. If both header and value are set, this header is sent on every call."},
		{Key: "secret_value", Label: "Secret Header Value", Type: "password", Required: false,
			Description: "Optional. Stored encrypted alongside the header name."},
	}
}

func (w *WebhookNotifier) ValidateProviderConfig(_ json.RawMessage) error {
	return nil
}

func (w *WebhookNotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg WebhookUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid webhook user config: %w", err)
	}
	if cfg.URL == "" {
		return fmt.Errorf("url is required")
	}
	return nil
}

func (w *WebhookNotifier) Send(ctx context.Context, opts SendOptions) error {
	var userCfg WebhookUserConfig
	if err := json.Unmarshal(opts.UserConfig, &userCfg); err != nil {
		return fmt.Errorf("invalid webhook user config: %w", err)
	}

	cves := make([]webhookCVE, len(opts.CVEs))
	for i, c := range opts.CVEs {
		cves[i] = webhookCVE{
			ID:       c.SourceUID,
			Title:    c.Title,
			Severity: c.Severity,
		}
	}

	payload := webhookPayload{
		Subject:  opts.Subject,
		Body:     opts.Body,
		CVECount: len(opts.CVEs),
		CVEs:     cves,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal webhook payload: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, userCfg.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if userCfg.SecretHeader != "" && userCfg.SecretValue != "" {
		req.Header.Set(userCfg.SecretHeader, userCfg.SecretValue)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}
