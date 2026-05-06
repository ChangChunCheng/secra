package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Compile-time interface assertions.
var _ Notifier = (*TeamsNotifier)(nil)
var _ ConfigDescriber = (*TeamsNotifier)(nil)

// TeamsNotifier sends notifications via Microsoft Teams incoming webhooks.
type TeamsNotifier struct{}

type teamsUserConfig struct {
	WebhookURL string `json:"webhook_url"`
}

func (t *TeamsNotifier) Type() string { return "teams" }

func (t *TeamsNotifier) ProviderConfigFields() []ConfigField { return nil }

func (t *TeamsNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Webhook URL", Type: "url", Required: true,
			Placeholder: "https://outlook.office.com/webhook/...",
			Description: "Channel → ⋯ → Connectors → Incoming Webhook → Configure → Copy URL.",
			HelpURL:     "https://learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook"},
	}
}

func (t *TeamsNotifier) ValidateProviderConfig(_ json.RawMessage) error {
	return nil
}

func (t *TeamsNotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg teamsUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid teams user config: %w", err)
	}
	if cfg.WebhookURL == "" {
		return fmt.Errorf("webhook_url is required")
	}
	return nil
}

func (t *TeamsNotifier) Send(ctx context.Context, opts SendOptions) error {
	var cfg teamsUserConfig
	if err := json.Unmarshal(opts.UserConfig, &cfg); err != nil {
		return fmt.Errorf("invalid teams user config: %w", err)
	}

	type textBlock struct {
		Type   string `json:"type"`
		Text   string `json:"text"`
		Weight string `json:"weight,omitempty"`
		Size   string `json:"size,omitempty"`
		Wrap   bool   `json:"wrap,omitempty"`
	}
	type adaptiveCard struct {
		Schema  string      `json:"$schema"`
		Type    string      `json:"type"`
		Version string      `json:"version"`
		Body    []textBlock `json:"body"`
	}
	type attachment struct {
		ContentType string       `json:"contentType"`
		ContentURL  *string      `json:"contentUrl"`
		Content     adaptiveCard `json:"content"`
	}
	type teamsPayload struct {
		Type        string       `json:"type"`
		Attachments []attachment `json:"attachments"`
	}

	payload, err := json.Marshal(teamsPayload{
		Type: "message",
		Attachments: []attachment{
			{
				ContentType: "application/vnd.microsoft.card.adaptive",
				ContentURL:  nil,
				Content: adaptiveCard{
					Schema:  "http://adaptivecards.io/schemas/adaptive-card.json",
					Type:    "AdaptiveCard",
					Version: "1.4",
					Body: []textBlock{
						{
							Type:   "TextBlock",
							Text:   opts.Subject,
							Weight: "Bolder",
							Size:   "Medium",
						},
						{
							Type: "TextBlock",
							Text: opts.Body,
							Wrap: true,
						},
					},
				},
			},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to marshal teams payload: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create teams request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send teams notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("teams webhook returned status %d", resp.StatusCode)
	}
	return nil
}
