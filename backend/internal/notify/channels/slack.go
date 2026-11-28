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

const maxSlackDisplayItems = 10

// SlackNotifier delivers rich Block Kit messages to Slack Incoming Webhooks.
type SlackNotifier struct {
	client *http.Client
}

// NewSlackNotifier constructs a Slack Incoming Webhook Notifier.
func NewSlackNotifier(client *http.Client) *SlackNotifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &SlackNotifier{client: client}
}

func (n *SlackNotifier) Type() domain.ChannelType {
	return domain.ChannelTypeSlack
}

func (n *SlackNotifier) ValidateConfig(cfg map[string]any) error {
	rawURL := configString(cfg, "webhook_url", "url")
	_, err := validateHTTPURL(rawURL, "webhook_url")
	return err
}

func (n *SlackNotifier) Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error {
	rawURL := configString(cfg, "webhook_url", "url")
	if _, err := validateHTTPURL(rawURL, "webhook_url"); err != nil {
		return err
	}

	bodyMap := buildSlackPayload(cfg, payload)
	body, err := json.Marshal(bodyMap)
	if err != nil {
		return fmt.Errorf("marshal slack payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SECRA-Alert-Engine/2.0")

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("slack request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned HTTP %d: %s", resp.StatusCode, readErrorBody(resp))
	}
	return nil
}

func buildSlackPayload(cfg map[string]any, payload AlertPayload) map[string]any {
	headline := truncateString(payloadHeadline(payload), 150)
	blocks := make([]map[string]any, 0, 8+len(payload.Items)*2)

	blocks = append(blocks, map[string]any{
		"type": "header",
		"text": map[string]any{
			"type":  "plain_text",
			"text":  headline,
			"emoji": true,
		},
	})

	modeLabel := "Immediate Alert"
	if payload.IsTest {
		modeLabel = "Test Notification"
	} else if payload.IsDigest {
		modeLabel = "Scheduled Digest"
	}

	metaFields := []map[string]any{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Team:*\n%s", firstNonEmpty(payload.TeamName, payload.TeamID, "N/A"))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Rule:*\n%s", firstNonEmpty(payload.RuleName, modeLabel))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Severity:*\n%s", highestPayloadSeverity(payload))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*KEV Items:*\n%d / %d", countKEVItems(payload.Items), len(payload.Items))},
	}
	blocks = append(blocks, map[string]any{
		"type":   "section",
		"fields": metaFields,
	})

	if msg := strings.TrimSpace(payload.Message); msg != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": msg,
			},
		})
	}

	if len(payload.Items) > 0 {
		blocks = append(blocks, map[string]any{"type": "divider"})
	}

	limit := len(payload.Items)
	if limit > maxSlackDisplayItems {
		limit = maxSlackDisplayItems
	}

	for i := 0; i < limit; i++ {
		item := payload.Items[i]
		id := itemIdentifier(item)
		titleLine := item.Title
		if id != "" {
			titleLine = fmt.Sprintf("*%s* — %s", id, item.Title)
		} else {
			titleLine = fmt.Sprintf("*%s*", item.Title)
		}

		kevLabel := "No"
		if item.IsKEV {
			kevLabel = "YES (Active Exploitation)"
		}

		fields := []map[string]any{
			{"type": "mrkdwn", "text": fmt.Sprintf("*Severity / CVSS:*\n%s (%s)", effectiveSeverity(item.Severity), formatCVSS(item.CVSSScore))},
			{"type": "mrkdwn", "text": fmt.Sprintf("*CISA KEV:*\n%s", kevLabel)},
			{"type": "mrkdwn", "text": fmt.Sprintf("*Region / Source:*\n%s / %s", firstNonEmpty(item.Region, "GLOBAL"), firstNonEmpty(item.SourceSlug, "unknown"))},
		}
		if len(item.AssetNames) > 0 {
			conf := string(item.MatchConfidence)
			if conf != "" {
				conf = fmt.Sprintf(" (%s)", conf)
			}
			fields = append(fields, map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*Matched Assets%s:*\n%s", conf, strings.Join(item.AssetNames, ", ")),
			})
		}

		sectionText := titleLine
		if summary := truncateString(item.Summary, 400); summary != "" {
			sectionText += "\n" + summary
		}
		if rem := truncateString(item.Remediation, 200); rem != "" {
			sectionText += fmt.Sprintf("\n*Remediation:* %s", rem)
		}

		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": sectionText,
			},
			"fields": fields,
		})

		if link := strings.TrimSpace(item.LinkURL); link != "" {
			blocks = append(blocks, map[string]any{
				"type": "actions",
				"elements": []map[string]any{
					{
						"type": "button",
						"text": map[string]any{
							"type":  "plain_text",
							"text":  "View in SECRA",
							"emoji": true,
						},
						"url": link,
					},
				},
			})
		}
	}

	if len(payload.Items) > limit {
		blocks = append(blocks, map[string]any{
			"type": "context",
			"elements": []map[string]any{
				{
					"type": "mrkdwn",
					"text": fmt.Sprintf("_...and %d more matching items._", len(payload.Items)-limit),
				},
			},
		})
	}

	footerParts := []string{
		fmt.Sprintf("SECRA v2 • %s", formatTimestamp(payload.GeneratedAt).Format(time.RFC3339)),
	}
	if payload.DeliveryID != "" {
		footerParts = append(footerParts, "Delivery: "+payload.DeliveryID)
	}
	blocks = append(blocks, map[string]any{
		"type": "context",
		"elements": []map[string]any{
			{
				"type": "mrkdwn",
				"text": strings.Join(footerParts, " | "),
			},
		},
	})

	out := map[string]any{
		"text":   headline,
		"blocks": blocks,
	}
	if ch := configString(cfg, "channel"); ch != "" {
		out["channel"] = ch
	}
	if user := configString(cfg, "username"); user != "" {
		out["username"] = user
	}
	if icon := configString(cfg, "icon_emoji"); icon != "" {
		out["icon_emoji"] = icon
	}
	return out
}
