package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const maxDiscordEmbeds = 10

// DiscordNotifier delivers Rich Embed payloads to Discord Webhooks.
type DiscordNotifier struct {
	client *http.Client
}

// NewDiscordNotifier constructs a Discord Webhook Notifier.
func NewDiscordNotifier(client *http.Client) *DiscordNotifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &DiscordNotifier{client: client}
}

func (n *DiscordNotifier) Type() domain.ChannelType {
	return domain.ChannelTypeDiscord
}

func (n *DiscordNotifier) ValidateConfig(cfg map[string]any) error {
	rawURL := configString(cfg, "webhook_url", "url")
	_, err := validateHTTPURL(rawURL, "webhook_url")
	return err
}

func (n *DiscordNotifier) Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error {
	rawURL := configString(cfg, "webhook_url", "url")
	if _, err := validateHTTPURL(rawURL, "webhook_url"); err != nil {
		return err
	}

	msg := buildDiscordPayload(cfg, payload)
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal discord payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build discord request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SECRA-Alert-Engine/2.0")

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("discord request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("discord webhook returned HTTP %d: %s", resp.StatusCode, readErrorBody(resp))
	}
	return nil
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

type discordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	URL         string              `json:"url,omitempty"`
	Color       int                 `json:"color"`
	Fields      []discordEmbedField `json:"fields,omitempty"`
	Timestamp   string              `json:"timestamp,omitempty"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
}

func buildDiscordPayload(cfg map[string]any, payload AlertPayload) map[string]any {
	headline := truncateString(payloadHeadline(payload), 2000)
	footerText := fmt.Sprintf("SECRA Alert • Team: %s • Rule: %s",
		firstNonEmpty(payload.TeamName, payload.TeamID, "N/A"),
		firstNonEmpty(payload.RuleName, payloadEventKind(payload)),
	)

	embeds := make([]discordEmbed, 0, len(payload.Items)+1)
	if len(payload.Items) == 0 {
		embeds = append(embeds, discordEmbed{
			Title:       truncateString(headline, 256),
			Description: firstNonEmpty(payload.Message, "SECRA notification channel connectivity test succeeded."),
			Color:       severityDecimalColor(domain.SeverityInfo),
			Timestamp:   formatTimestamp(payload.GeneratedAt).Format(time.RFC3339),
			Footer:      &discordEmbedFooter{Text: footerText},
		})
	} else {
		limit := len(payload.Items)
		if limit > maxDiscordEmbeds {
			limit = maxDiscordEmbeds
		}
		for i := 0; i < limit; i++ {
			item := payload.Items[i]
			id := itemIdentifier(item)
			title := item.Title
			if id != "" {
				title = fmt.Sprintf("%s — %s", id, item.Title)
			}

			descParts := make([]string, 0, 2)
			if s := truncateString(item.Summary, 1000); s != "" {
				descParts = append(descParts, s)
			}
			if rem := truncateString(item.Remediation, 400); rem != "" {
				descParts = append(descParts, "**Remediation:** "+rem)
			}

			kevValue := "No"
			if item.IsKEV {
				kevValue = "Yes (CISA KEV)"
			}

			fields := []discordEmbedField{
				{Name: "CVE / ID", Value: firstNonEmpty(id, "N/A"), Inline: true},
				{Name: "Severity", Value: fmt.Sprintf("%s (CVSS %s)", effectiveSeverity(item.Severity), formatCVSS(item.CVSSScore)), Inline: true},
				{Name: "KEV", Value: kevValue, Inline: true},
				{Name: "Region", Value: firstNonEmpty(item.Region, "GLOBAL"), Inline: true},
				{Name: "Source", Value: firstNonEmpty(item.SourceSlug, "unknown"), Inline: true},
			}
			if len(item.AssetNames) > 0 {
				assetVal := strings.Join(item.AssetNames, ", ")
				if item.MatchConfidence != "" {
					assetVal = fmt.Sprintf("%s (%s)", assetVal, item.MatchConfidence)
				}
				fields = append(fields, discordEmbedField{
					Name:   "Matched Assets",
					Value:  truncateString(assetVal, 1024),
					Inline: false,
				})
			}

			ts := item.Timestamp
			if ts.IsZero() {
				ts = payload.GeneratedAt
			}
			embeds = append(embeds, discordEmbed{
				Title:       truncateString(title, 256),
				Description: truncateString(strings.Join(descParts, "\n\n"), 4096),
				URL:         strings.TrimSpace(item.LinkURL),
				Color:       severityDecimalColor(item.Severity),
				Fields:      fields,
				Timestamp:   formatTimestamp(ts).Format(time.RFC3339),
				Footer:      &discordEmbedFooter{Text: footerText},
			})
		}
	}

	content := headline
	if len(payload.Items) > maxDiscordEmbeds {
		content = fmt.Sprintf("%s (+%d more items)", headline, len(payload.Items)-maxDiscordEmbeds)
	}

	out := map[string]any{
		"content": content,
		"embeds":  embeds,
	}
	if user := configString(cfg, "username"); user != "" {
		out["username"] = user
	}
	if avatar := configString(cfg, "avatar_url"); avatar != "" {
		out["avatar_url"] = avatar
	}
	return out
}
