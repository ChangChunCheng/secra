package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Compile-time interface assertions.
var _ Notifier = (*DiscordNotifier)(nil)
var _ ConfigDescriber = (*DiscordNotifier)(nil)

// DiscordNotifier sends notifications via Discord webhooks.
type DiscordNotifier struct{}

type discordUserConfig struct {
	WebhookURL string `json:"webhook_url"`
}

func (d *DiscordNotifier) Type() string { return "discord" }

func (d *DiscordNotifier) ProviderConfigFields() []ConfigField { return nil }

func (d *DiscordNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Webhook URL", Type: "url", Required: true,
			Placeholder: "https://discord.com/api/webhooks/...",
			Description: "Server Settings → Integrations → Webhooks → New Webhook → Copy URL.",
			HelpURL:     "https://support.discord.com/hc/en-us/articles/228383668",
			Pattern:     `^https://discord(app)?\.com/api/webhooks/.+`},
	}
}

func (d *DiscordNotifier) ValidateProviderConfig(_ json.RawMessage) error {
	return nil
}

func (d *DiscordNotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg discordUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid discord user config: %w", err)
	}
	if cfg.WebhookURL == "" {
		return fmt.Errorf("webhook_url is required")
	}
	if !strings.HasPrefix(cfg.WebhookURL, "https://discord.com/api/webhooks/") {
		return fmt.Errorf("webhook_url must start with https://discord.com/api/webhooks/")
	}
	return nil
}

func (d *DiscordNotifier) Send(ctx context.Context, opts SendOptions) error {
	var cfg discordUserConfig
	if err := json.Unmarshal(opts.UserConfig, &cfg); err != nil {
		return fmt.Errorf("invalid discord user config: %w", err)
	}

	content := fmt.Sprintf("**%s**\n%s", opts.Subject, opts.Body)
	if len(content) > 2000 {
		content = content[:2000]
	}

	payload, err := json.Marshal(map[string]string{"content": content})
	if err != nil {
		return fmt.Errorf("failed to marshal discord payload: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create discord request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send discord notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("discord webhook returned status %d", resp.StatusCode)
	}
	return nil
}
