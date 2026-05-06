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
var _ Notifier = (*LINENotifier)(nil)
var _ ConfigDescriber = (*LINENotifier)(nil)

// lineAPIBase is the base URL for the LINE Messaging API.
// package-level so tests can override.
var lineAPIBase = "https://api.line.me"

// LINENotifier sends notifications via the LINE Messaging API.
type LINENotifier struct{}

// LINEProviderConfig holds the channel access token for the LINE provider.
type LINEProviderConfig struct {
	ChannelAccessToken string `json:"channel_access_token"`
}

// LINEUserConfig holds the user ID for a LINE notification target.
type LINEUserConfig struct {
	UserID string `json:"user_id"`
}

func (l *LINENotifier) Type() string { return "line" }

func (l *LINENotifier) ProviderConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "channel_access_token", Label: "Channel Access Token",
			Type: "password", Required: true,
			Description: "Long-lived channel access token from LINE Developers Console.",
			HelpURL:     "https://developers.line.biz/console/"},
	}
}

func (l *LINENotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "user_id", Label: "User ID", Type: "text", Required: true,
			Placeholder: "U1234567890abcdef...",
			Description: "Your LINE user ID (starts with U). " +
				"Send a message to your bot once, then check the webhook event for your userId."},
	}
}

func (l *LINENotifier) ValidateProviderConfig(config json.RawMessage) error {
	var cfg LINEProviderConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid LINE provider config: %w", err)
	}
	if cfg.ChannelAccessToken == "" {
		return fmt.Errorf("channel_access_token is required")
	}
	return nil
}

func (l *LINENotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg LINEUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid LINE user config: %w", err)
	}
	if cfg.UserID == "" {
		return fmt.Errorf("user_id is required")
	}
	return nil
}

func (l *LINENotifier) Send(ctx context.Context, opts SendOptions) error {
	var provCfg LINEProviderConfig
	if err := json.Unmarshal(opts.ProviderConfig, &provCfg); err != nil {
		return fmt.Errorf("invalid LINE provider config: %w", err)
	}

	var userCfg LINEUserConfig
	if err := json.Unmarshal(opts.UserConfig, &userCfg); err != nil {
		return fmt.Errorf("invalid LINE user config: %w", err)
	}

	text := fmt.Sprintf("%s\n\n%s", opts.Subject, opts.Body)

	type lineMessage struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type linePayload struct {
		To       string        `json:"to"`
		Messages []lineMessage `json:"messages"`
	}

	payload, err := json.Marshal(linePayload{
		To: userCfg.UserID,
		Messages: []lineMessage{
			{Type: "text", Text: text},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to marshal LINE payload: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lineAPIBase+"/v2/bot/message/push", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create LINE request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+provCfg.ChannelAccessToken)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send LINE notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("LINE API returned status %d", resp.StatusCode)
	}
	return nil
}
