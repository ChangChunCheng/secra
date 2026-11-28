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

const maxTeamsDisplayItems = 10

// TeamsNotifier delivers Adaptive Card v1.4 messages to Microsoft Teams Incoming Webhooks.
type TeamsNotifier struct {
	client *http.Client
}

// NewTeamsNotifier constructs a Microsoft Teams Webhook Notifier.
func NewTeamsNotifier(client *http.Client) *TeamsNotifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &TeamsNotifier{client: client}
}

func (n *TeamsNotifier) Type() domain.ChannelType {
	return domain.ChannelTypeTeams
}

func (n *TeamsNotifier) ValidateConfig(cfg map[string]any) error {
	rawURL := configString(cfg, "webhook_url", "url")
	_, err := validateHTTPURL(rawURL, "webhook_url")
	return err
}

func (n *TeamsNotifier) Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error {
	rawURL := configString(cfg, "webhook_url", "url")
	if _, err := validateHTTPURL(rawURL, "webhook_url"); err != nil {
		return err
	}

	card := buildTeamsAdaptiveCardMessage(payload)
	body, err := json.Marshal(card)
	if err != nil {
		return fmt.Errorf("marshal teams adaptive card: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build teams request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SECRA-Alert-Engine/2.0")

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("teams request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("teams webhook returned HTTP %d: %s", resp.StatusCode, readErrorBody(resp))
	}
	return nil
}

func buildTeamsAdaptiveCardMessage(payload AlertPayload) map[string]any {
	headline := payloadHeadline(payload)
	highest := highestPayloadSeverity(payload)

	mode := "Immediate Alert"
	if payload.IsTest {
		mode = "Test Notification"
	} else if payload.IsDigest {
		mode = "Scheduled Digest"
	}

	body := []map[string]any{
		{
			"type":  "Container",
			"style": severityAdaptiveStyle(highest),
			"bleed": true,
			"items": []map[string]any{
				{
					"type":   "TextBlock",
					"text":   headline,
					"weight": "Bolder",
					"size":   "Medium",
					"wrap":   true,
				},
				{
					"type":     "TextBlock",
					"text":     fmt.Sprintf("Team: %s • Rule: %s • Mode: %s", firstNonEmpty(payload.TeamName, payload.TeamID, "N/A"), firstNonEmpty(payload.RuleName, mode), mode),
					"isSubtle": true,
					"spacing":  "None",
					"wrap":     true,
				},
			},
		},
	}

	if msg := strings.TrimSpace(payload.Message); msg != "" {
		body = append(body, map[string]any{
			"type": "TextBlock",
			"text": msg,
			"wrap": true,
		})
	}

	actions := make([]map[string]any, 0, 5)
	limit := len(payload.Items)
	if limit > maxTeamsDisplayItems {
		limit = maxTeamsDisplayItems
	}

	for i := 0; i < limit; i++ {
		item := payload.Items[i]
		id := itemIdentifier(item)
		title := item.Title
		if id != "" {
			title = fmt.Sprintf("%s — %s", id, item.Title)
		}

		kevVal := "No"
		if item.IsKEV {
			kevVal = "Yes (CISA KEV)"
		}

		facts := []map[string]any{
			{"title": "Severity", "value": fmt.Sprintf("%s (CVSS %s)", effectiveSeverity(item.Severity), formatCVSS(item.CVSSScore))},
			{"title": "KEV", "value": kevVal},
			{"title": "Region / Source", "value": fmt.Sprintf("%s / %s", firstNonEmpty(item.Region, "GLOBAL"), firstNonEmpty(item.SourceSlug, "unknown"))},
		}
		if len(item.AssetNames) > 0 {
			val := strings.Join(item.AssetNames, ", ")
			if item.MatchConfidence != "" {
				val = fmt.Sprintf("%s [%s]", val, item.MatchConfidence)
			}
			facts = append(facts, map[string]any{"title": "Matched Assets", "value": val})
		}
		if fixed := strings.TrimSpace(item.FixedVersion); fixed != "" {
			facts = append(facts, map[string]any{"title": "Fixed Version", "value": fixed})
		}

		itemContainer := []map[string]any{
			{
				"type":      "TextBlock",
				"text":      title,
				"weight":    "Bolder",
				"wrap":      true,
				"separator": true,
			},
			{
				"type":  "FactSet",
				"facts": facts,
			},
		}
		if summary := truncateString(item.Summary, 400); summary != "" {
			itemContainer = append(itemContainer, map[string]any{
				"type": "TextBlock",
				"text": summary,
				"wrap": true,
			})
		}
		if rem := truncateString(item.Remediation, 240); rem != "" {
			itemContainer = append(itemContainer, map[string]any{
				"type":     "TextBlock",
				"text":     "Remediation: " + rem,
				"isSubtle": true,
				"wrap":     true,
			})
		}

		body = append(body, map[string]any{
			"type":  "Container",
			"items": itemContainer,
		})

		if link := strings.TrimSpace(item.LinkURL); link != "" && len(actions) < 5 {
			btnTitle := "View Advisory"
			if id != "" {
				btnTitle = "Open " + id
			}
			actions = append(actions, map[string]any{
				"type":  "Action.OpenUrl",
				"title": btnTitle,
				"url":   link,
			})
		}
	}

	if len(payload.Items) > limit {
		body = append(body, map[string]any{
			"type":     "TextBlock",
			"text":     fmt.Sprintf("...and %d additional matching items.", len(payload.Items)-limit),
			"isSubtle": true,
			"wrap":     true,
		})
	}

	body = append(body, map[string]any{
		"type":      "TextBlock",
		"text":      fmt.Sprintf("SECRA v2 • %s", formatTimestamp(payload.GeneratedAt).Format(time.RFC3339)),
		"size":      "Small",
		"isSubtle":  true,
		"separator": true,
		"wrap":      true,
	})

	cardContent := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	if len(actions) > 0 {
		cardContent["actions"] = actions
	}

	return map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content":     cardContent,
			},
		},
	}
}
