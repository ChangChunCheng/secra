package channels

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	HeaderSECRAEvent      = "X-SECRA-Event"
	HeaderSECRADeliveryID = "X-SECRA-Delivery-ID"
	HeaderSECRASignature  = "X-SECRA-Signature"
)

// WebhookNotifier dispatches structured JSON payloads over HTTP POST with optional
// HMAC-SHA256 request signing via X-SECRA-Signature.
type WebhookNotifier struct {
	client *http.Client
}

// NewWebhookNotifier constructs a Generic Webhook Notifier.
func NewWebhookNotifier(client *http.Client) *WebhookNotifier {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &WebhookNotifier{client: client}
}

func (n *WebhookNotifier) Type() domain.ChannelType {
	return domain.ChannelTypeWebhook
}

func (n *WebhookNotifier) ValidateConfig(cfg map[string]any) error {
	rawURL := configString(cfg, "url", "webhook_url")
	_, err := validateHTTPURL(rawURL, "url")
	return err
}

// ComputeWebhookSignature returns the canonical X-SECRA-Signature header value
// formatted as "sha256=<hex(HMAC-SHA256(secret, body))>".
func ComputeWebhookSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature validates a received X-SECRA-Signature header against secret and rawBody
// using constant-time HMAC comparison.
func VerifyWebhookSignature(secret string, body []byte, sigHeader string) bool {
	if secret == "" {
		return false
	}
	sigHeader = strings.TrimSpace(sigHeader)
	if !strings.HasPrefix(sigHeader, "sha256=") {
		return false
	}
	providedHex := strings.TrimPrefix(sigHeader, "sha256=")
	providedMAC, err := hex.DecodeString(providedHex)
	if err != nil || len(providedMAC) != sha256.Size {
		return false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	expectedMAC := mac.Sum(nil)
	return hmac.Equal(providedMAC, expectedMAC)
}

type webhookEnvelope struct {
	Event       string      `json:"event"`
	DeliveryID  string      `json:"delivery_id"`
	GeneratedAt time.Time   `json:"generated_at"`
	IsDigest    bool        `json:"is_digest"`
	IsTest      bool        `json:"is_test"`
	Team        webhookTeam `json:"team"`
	Rule        webhookRule `json:"rule"`
	Message     string      `json:"message,omitempty"`
	ItemCount   int         `json:"item_count"`
	Items       []AlertItem `json:"items"`
}

type webhookTeam struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type webhookRule struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

func (n *WebhookNotifier) Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error {
	rawURL := configString(cfg, "url", "webhook_url")
	if _, err := validateHTTPURL(rawURL, "url"); err != nil {
		return err
	}

	items := payload.Items
	if items == nil {
		items = []AlertItem{}
	}

	eventName := payloadEventKind(payload)
	env := webhookEnvelope{
		Event:       eventName,
		DeliveryID:  payload.DeliveryID,
		GeneratedAt: formatTimestamp(payload.GeneratedAt),
		IsDigest:    payload.IsDigest,
		IsTest:      payload.IsTest,
		Team: webhookTeam{
			ID:   payload.TeamID,
			Name: payload.TeamName,
		},
		Rule: webhookRule{
			ID:   payload.RuleID,
			Name: payload.RuleName,
		},
		Message:   payload.Message,
		ItemCount: len(items),
		Items:     items,
	}

	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}

	// Apply optional custom headers first so SECRA-controlled security headers cannot be spoofed.
	for k, v := range configStringMap(cfg, "headers") {
		canonical := http.CanonicalHeaderKey(k)
		switch canonical {
		case "Content-Type", http.CanonicalHeaderKey(HeaderSECRAEvent),
			http.CanonicalHeaderKey(HeaderSECRADeliveryID),
			http.CanonicalHeaderKey(HeaderSECRASignature):
			continue
		default:
			req.Header.Set(k, v)
		}
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SECRA-Alert-Engine/2.0")
	req.Header.Set(HeaderSECRAEvent, eventName)
	if payload.DeliveryID != "" {
		req.Header.Set(HeaderSECRADeliveryID, payload.DeliveryID)
	}
	if secret := configString(cfg, "secret"); secret != "" {
		req.Header.Set(HeaderSECRASignature, ComputeWebhookSignature(secret, body))
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, readErrorBody(resp))
	}
	return nil
}
