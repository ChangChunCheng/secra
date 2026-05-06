package web

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"gitlab.com/jacky850509/secra/internal/model"
	"gitlab.com/jacky850509/secra/internal/notifier"
)

// ---------------------------------------------------------------------------
// Admin - Notification Providers
// ---------------------------------------------------------------------------

func (h *handler) apiAdminProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	u, ok := h.getUserFromSession(r)
	if !ok || u.Role != "admin" {
		h.respondError(w, 403, "Forbidden")
		return
	}

	var providers []model.NotificationProvider
	err := h.db.NewSelect().
		Model(&providers).
		Order("type ASC").
		Scan(r.Context())
	if err != nil {
		h.respondError(w, 500, "Failed to fetch providers")
		return
	}

	type providerResponse struct {
		model.NotificationProvider
		ProviderConfigFields []notifier.ConfigField `json:"provider_config_fields,omitempty"`
		UserConfigFields     []notifier.ConfigField `json:"user_config_fields,omitempty"`
	}

	result := make([]providerResponse, 0, len(providers))
	for _, p := range providers {
		pr := providerResponse{NotificationProvider: p}
		if n, err := h.registry.Get(p.Type); err == nil {
			if cd, ok := n.(notifier.ConfigDescriber); ok {
				pr.ProviderConfigFields = cd.ProviderConfigFields()
				pr.UserConfigFields = cd.UserConfigFields()
			}
		}
		result = append(result, pr)
	}

	h.respondJSON(w, 200, result)
}

func (h *handler) apiAdminProviderSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	u, ok := h.getUserFromSession(r)
	if !ok || u.Role != "admin" {
		h.respondError(w, 403, "Forbidden")
		return
	}

	seeds := []struct {
		Type string
		Name string
	}{
		{"email", "Email (SMTP)"},
		{"slack", "Slack"},
		{"discord", "Discord"},
		{"telegram", "Telegram"},
		{"line", "LINE"},
		{"teams", "Microsoft Teams"},
		{"webhook", "Webhook"},
	}

	for _, s := range seeds {
		_, err := h.db.NewInsert().
			Model(&model.NotificationProvider{
				Type: s.Type,
				Name: s.Name,
			}).
			On("CONFLICT (type) DO NOTHING").
			Exec(r.Context())
		if err != nil {
			h.respondError(w, 500, "Failed to seed providers")
			return
		}
	}

	h.respondJSON(w, 200, map[string]string{"status": "ok"})
}

func (h *handler) apiAdminProviderUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	u, ok := h.getUserFromSession(r)
	if !ok || u.Role != "admin" {
		h.respondError(w, 403, "Forbidden")
		return
	}

	// Extract provider ID from URL: /api/v1/admin/notification-providers/{id}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/notification-providers/")
	if id == "" {
		h.respondError(w, 400, "Provider ID is required")
		return
	}

	var req struct {
		Enabled *bool            `json:"enabled"`
		Name    string           `json:"name"`
		Config  *json.RawMessage `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, 400, "Invalid request body")
		return
	}

	// Fetch existing provider
	var provider model.NotificationProvider
	err := h.db.NewSelect().
		Model(&provider).
		Where("id = ?", id).
		Scan(r.Context())
	if err != nil {
		h.respondError(w, 404, "Provider not found")
		return
	}

	// Validate config if provided
	if req.Config != nil {
		if n, err := h.registry.Get(provider.Type); err == nil {
			if err := n.ValidateProviderConfig(*req.Config); err != nil {
				h.respondError(w, 400, "Invalid provider config: "+err.Error())
				return
			}
		}
	}

	// Build update query
	q := h.db.NewUpdate().Model(&provider).Where("id = ?", id)
	if req.Enabled != nil {
		provider.Enabled = *req.Enabled
		q.Column("enabled")
	}
	if req.Name != "" {
		provider.Name = req.Name
		q.Column("name")
	}
	if req.Config != nil {
		provider.Config = *req.Config
		q.Column("config")
	}
	provider.UpdatedAt = time.Now()
	q.Column("updated_at")

	if _, err := q.Exec(r.Context()); err != nil {
		h.respondError(w, 500, "Failed to update provider")
		return
	}

	h.respondJSON(w, 200, provider)
}

// ---------------------------------------------------------------------------
// User - Available Providers
// ---------------------------------------------------------------------------

func (h *handler) apiAvailableProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	_, ok := h.getUserFromSession(r)
	if !ok {
		h.respondError(w, 401, "Unauthorized")
		return
	}

	var providers []model.NotificationProvider
	err := h.db.NewSelect().
		Model(&providers).
		Where("enabled = true").
		Order("type ASC").
		Scan(r.Context())
	if err != nil {
		h.respondError(w, 500, "Failed to fetch providers")
		return
	}

	type providerResponse struct {
		ID               uuid.UUID              `json:"id"`
		Type             string                 `json:"type"`
		Name             string                 `json:"name"`
		UserConfigFields []notifier.ConfigField `json:"user_config_fields,omitempty"`
	}

	result := make([]providerResponse, 0, len(providers))
	for _, p := range providers {
		n, err := h.registry.Get(p.Type)
		if err != nil {
			continue
		}
		if err := n.ValidateProviderConfig(p.Config); err != nil {
			// Provider is enabled but admin hasn't completed required config.
			// Hide from users so they don't connect to a broken channel.
			continue
		}
		pr := providerResponse{
			ID:   p.ID,
			Type: p.Type,
			Name: p.Name,
		}
		if cd, ok := n.(notifier.ConfigDescriber); ok {
			pr.UserConfigFields = cd.UserConfigFields()
		}
		result = append(result, pr)
	}

	h.respondJSON(w, 200, result)
}

// ---------------------------------------------------------------------------
// User - Notification Channels
// ---------------------------------------------------------------------------

func (h *handler) apiUserChannels(w http.ResponseWriter, r *http.Request) {
	u, ok := h.getUserFromSession(r)
	if !ok {
		h.respondError(w, 401, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		var channels []model.NotificationChannel
		err := h.db.NewSelect().
			Model(&channels).
			Relation("Provider").
			Where("notification_channel.user_id = ?", u.ID).
			Order("notification_channel.created_at ASC").
			Scan(r.Context())
		if err != nil {
			log.Printf("notification_handlers: failed to fetch channels for user %s: %v", u.ID, err)
			h.respondError(w, 500, "Failed to fetch channels")
			return
		}
		if channels == nil {
			channels = []model.NotificationChannel{}
		}
		h.respondJSON(w, 200, channels)

	case http.MethodPost:
		var req struct {
			ProviderID string          `json:"provider_id"`
			Config     json.RawMessage `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			h.respondError(w, 400, "Invalid request body")
			return
		}
		if req.ProviderID == "" {
			h.respondError(w, 400, "provider_id is required")
			return
		}

		// Verify provider exists and is enabled
		var provider model.NotificationProvider
		err := h.db.NewSelect().
			Model(&provider).
			Where("id = ? AND enabled = true", req.ProviderID).
			Scan(r.Context())
		if err != nil {
			h.respondError(w, 404, "Provider not found or not enabled")
			return
		}

		// Validate user config
		if n, err := h.registry.Get(provider.Type); err == nil {
			if err := n.ValidateUserConfig(req.Config); err != nil {
				h.respondError(w, 400, "Invalid channel config: "+err.Error())
				return
			}
		}

		providerID, _ := uuid.Parse(req.ProviderID)
		channel := &model.NotificationChannel{
			UserID:     u.ID,
			ProviderID: providerID,
			Enabled:    true,
			Config:     req.Config,
		}

		_, err = h.db.NewInsert().Model(channel).Exec(r.Context())
		if err != nil {
			h.respondError(w, 500, "Failed to create channel")
			return
		}

		h.respondJSON(w, 201, map[string]interface{}{
			"status": "ok",
			"id":     channel.ID.String(),
		})

	default:
		h.respondError(w, 405, "Method not allowed")
	}
}

func (h *handler) apiUserChannelUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := h.getUserFromSession(r)
	if !ok {
		h.respondError(w, 401, "Unauthorized")
		return
	}

	// Extract channel ID from URL: /api/v1/notification-channels/{id}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/notification-channels/")
	if id == "" {
		h.respondError(w, 400, "Channel ID is required")
		return
	}

	// Verify channel belongs to user
	var channel model.NotificationChannel
	err := h.db.NewSelect().
		Model(&channel).
		Relation("Provider").
		Where("notification_channel.id = ? AND notification_channel.user_id = ?", id, u.ID).
		Scan(r.Context())
	if err != nil {
		h.respondError(w, 404, "Channel not found")
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req struct {
			Enabled *bool            `json:"enabled"`
			Config  *json.RawMessage `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			h.respondError(w, 400, "Invalid request body")
			return
		}

		// Validate config if provided
		if req.Config != nil && channel.Provider != nil {
			if n, err := h.registry.Get(channel.Provider.Type); err == nil {
				if err := n.ValidateUserConfig(*req.Config); err != nil {
					h.respondError(w, 400, "Invalid channel config: "+err.Error())
					return
				}
			}
		}

		q := h.db.NewUpdate().Model(&channel).Where("id = ?", id)
		if req.Enabled != nil {
			channel.Enabled = *req.Enabled
			q.Column("enabled")
		}
		if req.Config != nil {
			channel.Config = *req.Config
			q.Column("config")
		}
		channel.UpdatedAt = time.Now()
		q.Column("updated_at")

		if _, err := q.Exec(r.Context()); err != nil {
			h.respondError(w, 500, "Failed to update channel")
			return
		}

		h.respondJSON(w, 200, channel)

	case http.MethodDelete:
		_, err := h.db.NewDelete().
			Model((*model.NotificationChannel)(nil)).
			Where("id = ? AND user_id = ?", id, u.ID).
			Exec(r.Context())
		if err != nil {
			h.respondError(w, 500, "Failed to delete channel")
			return
		}
		h.respondJSON(w, 200, map[string]string{"status": "ok"})

	default:
		h.respondError(w, 405, "Method not allowed")
	}
}

// ---------------------------------------------------------------------------
// User - Test Channel
// ---------------------------------------------------------------------------

func (h *handler) apiTestChannel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	u, ok := h.getUserFromSession(r)
	if !ok {
		h.respondError(w, 401, "Unauthorized")
		return
	}

	var req struct {
		ChannelID string `json:"channel_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, 400, "Invalid request body")
		return
	}
	if req.ChannelID == "" {
		h.respondError(w, 400, "channel_id is required")
		return
	}

	// Fetch channel with provider, verify ownership
	var channel model.NotificationChannel
	err := h.db.NewSelect().
		Model(&channel).
		Relation("Provider").
		Where("notification_channel.id = ? AND notification_channel.user_id = ?", req.ChannelID, u.ID).
		Scan(r.Context())
	if err != nil {
		h.respondError(w, 404, "Channel not found")
		return
	}

	if channel.Provider == nil || !channel.Provider.Enabled {
		h.respondError(w, 400, "Provider is not enabled")
		return
	}

	n, err := h.registry.Get(channel.Provider.Type)
	if err != nil {
		h.respondError(w, 500, "Notifier not available for provider type: "+channel.Provider.Type)
		return
	}

	userConfig := channel.Config
	if channel.Provider.Type == "email" {
		var user model.User
		if err := h.db.NewSelect().Model(&user).
			Column("email").
			Where("id = ?", u.ID).
			Scan(r.Context()); err != nil {
			h.respondError(w, 500, "Failed to load user email: "+err.Error())
			return
		}
		cfg, err := notifier.BuildEmailUserConfigJSON(user.Email)
		if err != nil {
			h.respondError(w, 500, "Failed to build email config: "+err.Error())
			return
		}
		userConfig = cfg
	}

	opts := notifier.SendOptions{
		ProviderConfig: channel.Provider.Config,
		UserConfig:     userConfig,
		Subject:        "SECRA Test Notification",
		Body:           "This is a test notification from SECRA.",
	}

	if err := n.Send(r.Context(), opts); err != nil {
		h.respondError(w, 500, "Failed to send test notification: "+err.Error())
		return
	}

	h.respondJSON(w, 200, map[string]string{"status": "ok"})
}

// apiAdminProviderTest validates the provider config and a temporary user
// config supplied by the admin, then sends a single test message via the
// notifier. Result is NOT written to notification_logs (admin debug only).
func (h *handler) apiAdminProviderTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.respondError(w, 405, "Method not allowed")
		return
	}

	u, ok := h.getUserFromSession(r)
	if !ok || u.Role != "admin" {
		h.respondError(w, 403, "Forbidden")
		return
	}

	// Path: /api/v1/admin/notification-providers/{id}/test
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/notification-providers/")
	id := strings.TrimSuffix(rest, "/test")
	if id == "" || id == rest {
		h.respondError(w, 400, "Provider ID is required")
		return
	}

	var req struct {
		UserConfig  json.RawMessage `json:"user_config"`
		TestMessage string          `json:"test_message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, 400, "Invalid request body")
		return
	}

	var provider model.NotificationProvider
	if err := h.db.NewSelect().Model(&provider).
		Where("id = ?", id).
		Scan(r.Context()); err != nil {
		h.respondError(w, 404, "Provider not found")
		return
	}

	n, err := h.registry.Get(provider.Type)
	if err != nil {
		h.respondError(w, 500, "Notifier not available for provider type: "+provider.Type)
		return
	}

	if err := n.ValidateProviderConfig(provider.Config); err != nil {
		h.respondError(w, 400, "Provider config invalid: "+err.Error())
		return
	}

	userConfig := req.UserConfig
	if provider.Type == "email" && len(userConfig) == 0 {
		// Default email test recipient: the admin's own email.
		var admin model.User
		if err := h.db.NewSelect().Model(&admin).
			Column("email").
			Where("id = ?", u.ID).
			Scan(r.Context()); err != nil {
			h.respondError(w, 500, "Failed to load admin email: "+err.Error())
			return
		}
		userConfig, err = notifier.BuildEmailUserConfigJSON(admin.Email)
		if err != nil {
			h.respondError(w, 500, "Failed to build email config: "+err.Error())
			return
		}
	}

	if err := n.ValidateUserConfig(userConfig); err != nil {
		h.respondError(w, 400, "User config invalid: "+err.Error())
		return
	}

	body := req.TestMessage
	if body == "" {
		body = "This is a test notification from SECRA admin."
	}

	if err := n.Send(r.Context(), notifier.SendOptions{
		ProviderConfig: provider.Config,
		UserConfig:     userConfig,
		Subject:        "SECRA Admin Test",
		Body:           body,
	}); err != nil {
		// Full error (which can include URLs containing bot tokens for
		// telegram/line) goes to server logs only. Client gets a sanitized
		// message — preserves the notifier's own message but strips the
		// token-bearing URL substring if present.
		log.Printf("admin test failed for provider %s (%s): %v", provider.ID, provider.Type, err)
		h.respondError(w, 500, "Test failed: "+sanitizeNotifierError(err))
		return
	}

	h.respondJSON(w, 200, map[string]string{"status": "ok"})
}

// routeAdminProviderEndpoints multiplexes POST /{id}/test to apiAdminProviderTest
// and falls through to apiAdminProviderUpdate for everything else.
func (h *handler) routeAdminProviderEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/test") {
		h.apiAdminProviderTest(w, r)
		return
	}
	h.apiAdminProviderUpdate(w, r)
}

// sanitizeNotifierError removes URLs that may carry secrets (e.g., the bot
// token in Telegram's API URL) before returning an error message to the
// client. Anything matching `https://...` (whitespace-bounded) is replaced
// with `<provider-url>`.
func sanitizeNotifierError(err error) string {
	if err == nil {
		return ""
	}
	parts := strings.Fields(err.Error())
	for i, p := range parts {
		if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
			parts[i] = "<provider-url>"
		}
	}
	return strings.Join(parts, " ")
}
