package notifier

import (
	"context"
	"encoding/json"
	"gitlab.com/jacky850509/secra/internal/model"
)

// Notifier is the interface all notification channel implementations must satisfy.
type Notifier interface {
	Type() string
	ValidateProviderConfig(config json.RawMessage) error
	ValidateUserConfig(config json.RawMessage) error
	Send(ctx context.Context, opts SendOptions) error
}

type SendOptions struct {
	ProviderConfig json.RawMessage
	UserConfig     json.RawMessage
	Subject        string
	Body           string
	CVEs           []model.CVE
}

// ConfigField describes a single config field for UI rendering.
type ConfigField struct {
	Key         string        `json:"key"`
	Label       string        `json:"label"`
	Type        string        `json:"type"`        // "text" | "password" | "number" | "url" | "select"
	Required    bool          `json:"required"`
	Placeholder string        `json:"placeholder"`
	Description string        `json:"description,omitempty"`
	HelpURL     string        `json:"help_url,omitempty"`
	Options     []FieldOption `json:"options,omitempty"`
	Pattern     string        `json:"pattern,omitempty"`
}

// FieldOption is an option entry for select-type fields.
type FieldOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// ConfigDescriber is optionally implemented by Notifiers to describe their config fields
// so the frontend can dynamically render settings forms.
type ConfigDescriber interface {
	ProviderConfigFields() []ConfigField
	UserConfigFields() []ConfigField
}
