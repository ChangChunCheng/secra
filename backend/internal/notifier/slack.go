package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var _ Notifier = (*SlackNotifier)(nil)
var _ ConfigDescriber = (*SlackNotifier)(nil)

type SlackNotifier struct{}

type SlackUserConfig struct {
	WebhookURL string `json:"webhook_url"`
}

type slackPayload struct {
	Text string `json:"text"`
}

func (s *SlackNotifier) Type() string { return "slack" }

func (s *SlackNotifier) ProviderConfigFields() []ConfigField {
	return nil
}

func (s *SlackNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Slack Webhook URL", Type: "url", Required: true,
			Placeholder: "https://hooks.slack.com/services/T.../B.../xxx",
			Description: "Create an Incoming Webhook in your Slack workspace and paste the URL here.",
			HelpURL:     "https://api.slack.com/messaging/webhooks",
			Pattern:     `^https://hooks\.slack\.com/services/.+`},
	}
}

func (s *SlackNotifier) ValidateProviderConfig(_ json.RawMessage) error {
	return nil
}

func (s *SlackNotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg SlackUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid slack user config: %w", err)
	}
	if cfg.WebhookURL == "" {
		return fmt.Errorf("webhook_url is required")
	}
	if !strings.HasPrefix(cfg.WebhookURL, "https://hooks.slack.com/") {
		return fmt.Errorf("webhook_url must start with https://hooks.slack.com/")
	}
	return nil
}

func (s *SlackNotifier) Send(ctx context.Context, opts SendOptions) error {
	var userCfg SlackUserConfig
	if err := json.Unmarshal(opts.UserConfig, &userCfg); err != nil {
		return fmt.Errorf("invalid slack user config: %w", err)
	}

	payload := slackPayload{
		Text: "*" + opts.Subject + "*\n" + opts.Body,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal slack payload: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, userCfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("slack request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack returned status %d", resp.StatusCode)
	}

	return nil
}
