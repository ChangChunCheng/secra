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
var _ Notifier = (*TelegramNotifier)(nil)
var _ ConfigDescriber = (*TelegramNotifier)(nil)

// telegramAPIBase is the base URL for the Telegram Bot API.
// package-level so tests can override.
var telegramAPIBase = "https://api.telegram.org"

// TelegramNotifier sends notifications via Telegram Bot API.
type TelegramNotifier struct{}

// TelegramProviderConfig holds the bot token for the Telegram provider.
type TelegramProviderConfig struct {
	BotToken string `json:"bot_token"`
}

// TelegramUserConfig holds the chat ID for a Telegram notification target.
type TelegramUserConfig struct {
	ChatID string `json:"chat_id"`
}

func (t *TelegramNotifier) Type() string { return "telegram" }

func (t *TelegramNotifier) ProviderConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "bot_token", Label: "Bot Token", Type: "password", Required: true,
			Placeholder: "123456:ABC-DEF...",
			Description: "Token from @BotFather. Create a bot first if you don't have one.",
			HelpURL:     "https://core.telegram.org/bots#how-do-i-create-a-bot"},
	}
}

func (t *TelegramNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "chat_id", Label: "Chat ID", Type: "text", Required: true,
			Placeholder: "-1001234567890",
			Description: "Your personal chat with the bot, or a group/channel ID. " +
				"Send /start to your bot, then visit https://api.telegram.org/bot<TOKEN>/getUpdates to see your chat ID."},
	}
}

func (t *TelegramNotifier) ValidateProviderConfig(config json.RawMessage) error {
	var cfg TelegramProviderConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid telegram provider config: %w", err)
	}
	if cfg.BotToken == "" {
		return fmt.Errorf("bot_token is required")
	}
	return nil
}

func (t *TelegramNotifier) ValidateUserConfig(config json.RawMessage) error {
	var cfg TelegramUserConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid telegram user config: %w", err)
	}
	if cfg.ChatID == "" {
		return fmt.Errorf("chat_id is required")
	}
	return nil
}

func (t *TelegramNotifier) Send(ctx context.Context, opts SendOptions) error {
	var provCfg TelegramProviderConfig
	if err := json.Unmarshal(opts.ProviderConfig, &provCfg); err != nil {
		return fmt.Errorf("invalid telegram provider config: %w", err)
	}

	var userCfg TelegramUserConfig
	if err := json.Unmarshal(opts.UserConfig, &userCfg); err != nil {
		return fmt.Errorf("invalid telegram user config: %w", err)
	}

	text := fmt.Sprintf("*%s*\n%s", opts.Subject, opts.Body)

	payload, err := json.Marshal(map[string]string{
		"chat_id":    userCfg.ChatID,
		"text":       text,
		"parse_mode": "Markdown",
	})
	if err != nil {
		return fmt.Errorf("failed to marshal telegram payload: %w", err)
	}

	url := fmt.Sprintf("%s/bot%s/sendMessage", telegramAPIBase, provCfg.BotToken)

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create telegram request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send telegram notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telegram API returned status %d", resp.StatusCode)
	}
	return nil
}
