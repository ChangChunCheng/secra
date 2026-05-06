# Notification System Redesign — Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Move notification provider configuration from env vars to the admin WebUI, restructure the admin page into Provider-Configuration and Channel-Type zones, add admin test endpoints, fix the email channel-test bug, and add per-field schema metadata for richer dynamic forms.

**Architecture:** Backend keeps the existing notifier registry + ConfigDescriber pattern but extends `ConfigField` with description / helpURL / options / pattern; a new admin-side test endpoint validates provider configs without writing to the user audit log; an additive migration seeds seven empty provider rows so admin can configure all types via the UI. Frontend admin page splits into two semantic zones with status chips and a Test modal; user page surfaces the recipient (account email) and masks webhook URLs.

**Tech Stack:** Go 1.25, Bun ORM, Postgres 17, Cobra CLI · Next.js 16, RTK Query, Tailwind v4, Lucide React · Python uv + pytest-playwright for e2e.

**Design source:** `docs/plans/2026-05-06-notification-system-redesign-design.md`

**Worktree branch:** `worktree-notification-redesign` (will be merged back to `feature/multi-channel-notifications`)

---

## Pre-flight

Working directory throughout this plan: `/Users/jackychang/projects/secra/.claude/worktrees/notification-redesign`

The dev Postgres in `secra-db` container is shared with the main checkout. Migration 010 is purely additive (`ON CONFLICT DO NOTHING`), so the existing data is preserved either way.

Run baseline once before starting:

```bash
cd backend && go test ./...
```

Expected: `ok internal/notifier`, `ok internal/parser/nvd/v1`, others have no test files. If anything fails that is unrelated to our work, stop and investigate.

---

## Phase 1 — Backend foundation

### Task 1: Extend `ConfigField` struct

**Files:**
- Modify: `backend/internal/notifier/notifier.go`

**Step 1: Update the struct**

Replace the existing `ConfigField` definition with:

```go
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
```

**Step 2: Verify compilation**

```bash
cd backend && go build ./...
```

Expected: clean build.

**Step 3: Commit**

```bash
git add backend/internal/notifier/notifier.go
git commit -m "feat(notifier): extend ConfigField with description, helpURL, options, pattern"
```

---

### Task 2: Update each notifier's ConfigDescriber

**Files:**
- Modify: `backend/internal/notifier/email.go`
- Modify: `backend/internal/notifier/telegram.go`
- Modify: `backend/internal/notifier/line.go`
- Modify: `backend/internal/notifier/slack.go`
- Modify: `backend/internal/notifier/discord.go`
- Modify: `backend/internal/notifier/teams.go`
- Modify: `backend/internal/notifier/webhook.go`

**Step 1: Email — make encryption a select; add descriptions**

In `email.go`, replace `ProviderConfigFields` with:

```go
func (e *EmailNotifier) ProviderConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "host", Label: "SMTP Host", Type: "text", Required: true,
			Placeholder: "smtp.gmail.com",
			Description: "Hostname of your outgoing SMTP server."},
		{Key: "port", Label: "SMTP Port", Type: "number", Required: true,
			Placeholder: "587",
			Description: "Common: 587 (STARTTLS), 465 (SSL/TLS), 25 (NONE)."},
		{Key: "user", Label: "Username", Type: "text", Required: true,
			Description: "SMTP login username — usually the From address."},
		{Key: "password", Label: "Password", Type: "password", Required: true,
			Description: "App password recommended; do not use your main account password."},
		{Key: "from", Label: "From Address", Type: "text", Required: true,
			Placeholder: "noreply@example.com",
			Description: "Email address users will see in the From header."},
		{Key: "encryption", Label: "Encryption", Type: "select", Required: true,
			Description: "Transport encryption mode for the SMTP connection.",
			Options: []FieldOption{
				{Value: "STARTTLS", Label: "STARTTLS (recommended, port 587)"},
				{Value: "SSL", Label: "SSL/TLS (port 465)"},
				{Value: "NONE", Label: "None (insecure, plaintext)"},
			}},
	}
}
```

**Step 2: Telegram — add help URL and descriptions**

In `telegram.go`, replace `ProviderConfigFields` and `UserConfigFields`:

```go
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
```

**Step 3: LINE — add help URL and description**

In `line.go`, replace fields:

```go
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
```

**Step 4: Slack — description and help URL on webhook URL**

In `slack.go`:

```go
func (s *SlackNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Slack Webhook URL", Type: "url", Required: true,
			Placeholder: "https://hooks.slack.com/services/T.../B.../xxx",
			Description: "Create an Incoming Webhook in your Slack workspace and paste the URL here.",
			HelpURL:     "https://api.slack.com/messaging/webhooks",
			Pattern:     `^https://hooks\.slack\.com/services/.+`},
	}
}
```

**Step 5: Discord**

In `discord.go`:

```go
func (d *DiscordNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Webhook URL", Type: "url", Required: true,
			Placeholder: "https://discord.com/api/webhooks/...",
			Description: "Server Settings → Integrations → Webhooks → New Webhook → Copy URL.",
			HelpURL:     "https://support.discord.com/hc/en-us/articles/228383668",
			Pattern:     `^https://discord(app)?\.com/api/webhooks/.+`},
	}
}
```

**Step 6: Teams**

In `teams.go`:

```go
func (t *TeamsNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "webhook_url", Label: "Webhook URL", Type: "url", Required: true,
			Placeholder: "https://outlook.office.com/webhook/...",
			Description: "Channel → ⋯ → Connectors → Incoming Webhook → Configure → Copy URL.",
			HelpURL:     "https://learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook"},
	}
}
```

**Step 7: Webhook**

In `webhook.go`:

```go
func (w *WebhookNotifier) UserConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "url", Label: "Webhook URL", Type: "url", Required: true,
			Description: "Endpoint that will receive a POST with subject, body, and matching CVEs."},
		{Key: "secret_header", Label: "Secret Header Name", Type: "text", Required: false,
			Placeholder: "X-Webhook-Secret",
			Description: "Optional. If both header and value are set, this header is sent on every call."},
		{Key: "secret_value", Label: "Secret Header Value", Type: "password", Required: false,
			Description: "Optional. Stored encrypted alongside the header name."},
	}
}
```

**Step 8: Build & commit**

```bash
cd backend && go build ./...
go test ./internal/notifier/...
```

Expected: clean build, registry tests still pass.

```bash
git add backend/internal/notifier/email.go backend/internal/notifier/telegram.go \
        backend/internal/notifier/line.go backend/internal/notifier/slack.go \
        backend/internal/notifier/discord.go backend/internal/notifier/teams.go \
        backend/internal/notifier/webhook.go
git commit -m "feat(notifier): add field metadata (description, helpURL, options) to all providers"
```

---

### Task 3: Extract email user-config helper + fix test channel bug

**Files:**
- Modify: `backend/internal/notifier/dispatcher.go`
- Modify: `backend/internal/api/web/notification_handlers.go`
- Test: `backend/internal/notifier/email_user_config_test.go` (new)

**Step 1: Write the failing test**

Create `backend/internal/notifier/email_user_config_test.go`:

```go
package notifier

import (
	"encoding/json"
	"testing"
)

func TestBuildEmailUserConfigJSON(t *testing.T) {
	got, err := BuildEmailUserConfigJSON("user@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var parsed map[string]string
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["to"] != "user@example.com" {
		t.Fatalf("expected to=user@example.com, got %q", parsed["to"])
	}
}
```

**Step 2: Run the test, see it fail**

```bash
cd backend && go test ./internal/notifier/ -run TestBuildEmailUserConfigJSON -v
```

Expected: `undefined: BuildEmailUserConfigJSON`.

**Step 3: Add the helper**

Append to `backend/internal/notifier/email.go` (bottom of file):

```go
// BuildEmailUserConfigJSON returns the JSON body that the dispatcher and the
// admin/user test endpoints inject as the per-channel user config for email.
// Email is the only provider that has no user-side fields — the recipient is
// always the user's account email.
func BuildEmailUserConfigJSON(toEmail string) ([]byte, error) {
	return json.Marshal(map[string]string{"to": toEmail})
}
```

**Step 4: Run the test, see it pass**

```bash
cd backend && go test ./internal/notifier/ -run TestBuildEmailUserConfigJSON -v
```

Expected: PASS.

**Step 5: Use the helper in dispatcher**

In `backend/internal/notifier/dispatcher.go`, replace the inline `json.Marshal(map[string]string{"to": user.Email})` block (around line 70) with `BuildEmailUserConfigJSON(user.Email)`. The surrounding code:

```go
if ch.Provider.Type == "email" {
    var user model.User
    err := d.db.NewSelect().
        Model(&user).
        Column("email").
        Where("id = ?", userID).
        Scan(ctx)
    if err != nil {
        log.Printf("dispatcher: failed to query email for user %s: %v", userID, err)
        continue
    }
    userCfg, err := BuildEmailUserConfigJSON(user.Email)
    if err != nil {
        log.Printf("dispatcher: failed to build email user config: %v", err)
        continue
    }
    opts.UserConfig = userCfg
}
```

**Step 6: Use the helper in apiTestChannel**

In `backend/internal/api/web/notification_handlers.go`, in `apiTestChannel`, after the channel is fetched and `provider.Enabled` check, before the existing `opts := notifier.SendOptions{...}` block, add the email-injection logic:

```go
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
```

**Step 7: Build & test**

```bash
cd backend && go build ./...
go test ./internal/notifier/...
```

Expected: clean build, all notifier tests pass.

**Step 8: Commit**

```bash
git add backend/internal/notifier/email.go \
        backend/internal/notifier/email_user_config_test.go \
        backend/internal/notifier/dispatcher.go \
        backend/internal/api/web/notification_handlers.go
git commit -m "fix(notifier): inject user.email into apiTestChannel for email type

Extract BuildEmailUserConfigJSON helper and use it in both the dispatcher
and the test-channel handler so email tests stop failing with
'recipient email (to) is required'."
```

---

### Task 4: Migration 010 — seed seven empty provider rows

**Files:**
- Create: `backend/migrations/v0/010_seed_notification_provider_types.up.sql`
- Create: `backend/migrations/v0/010_seed_notification_provider_types.down.sql`

**Step 1: Write the up migration**

```sql
-- Seed one disabled placeholder row per provider type so admins can configure
-- them via the WebUI. Existing rows with non-empty config are preserved by
-- ON CONFLICT (type) DO NOTHING.
INSERT INTO notification_providers (type, name, enabled, config)
VALUES
    ('email',    'Email',           false, '{}'::jsonb),
    ('slack',    'Slack',           false, '{}'::jsonb),
    ('discord',  'Discord',         false, '{}'::jsonb),
    ('telegram', 'Telegram',        false, '{}'::jsonb),
    ('line',     'LINE',            false, '{}'::jsonb),
    ('teams',    'Microsoft Teams', false, '{}'::jsonb),
    ('webhook',  'Webhook',         false, '{}'::jsonb)
ON CONFLICT (type) DO NOTHING;
```

**Step 2: Write the down migration**

Conservative — only deletes rows that are still empty placeholders, so any admin-supplied config survives a rollback.

```sql
DELETE FROM notification_providers
WHERE type IN ('email', 'slack', 'discord', 'telegram', 'line', 'teams', 'webhook')
  AND config = '{}'::jsonb
  AND enabled = false;
```

**Step 3: Apply against the running dev DB**

```bash
docker exec secra-server secra migrate up 2>&1 | tail -10
```

Expected: success, ideally `migration 010 applied` (or however the runner reports it).

If the running container's `secra` binary is older than this checkout, build & restart from this worktree:

```bash
cd /Users/jackychang/projects/secra/.claude/worktrees/notification-redesign
make build && make docker-up
```

Then re-run the migrate command.

**Step 4: Verify DB state**

```bash
docker exec secra-db psql -U postgres -d secra -c \
  "SELECT type, enabled FROM notification_providers ORDER BY type;"
```

Expected: 7 rows, types as above. (Existing rows with non-empty config keep their state.)

**Step 5: Commit**

```bash
git add backend/migrations/v0/010_seed_notification_provider_types.up.sql \
        backend/migrations/v0/010_seed_notification_provider_types.down.sql
git commit -m "feat(db): migration 010 seeds seven notification provider type placeholders"
```

---

### Task 5: Remove env-based provider seeding

**Files:**
- Modify: `backend/cmd/server/main.go`
- Modify: `backend/internal/config/config.go`
- Modify: `template.env`

**Step 1: Delete `seedNotificationProviders` function**

In `backend/cmd/server/main.go`:
- Remove the call site (around line 48: `seedNotificationProviders(dbWrapper, cfg)`).
- Delete the entire `seedNotificationProviders` function (around lines 172–257).
- Remove the `encoding/json` import if it's now unused.

**Step 2: Add deprecation warning in main.go**

Insert this block right after `cfg := config.Load()` in `main`:

```go
// Notification provider configuration moved from env to /admin/notifications.
deprecatedNotifEnv := []string{
    "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS",
    "SMTP_FROM", "SMTP_ENCRYPTION",
    "TELEGRAM_BOT_TOKEN", "LINE_CHANNEL_ACCESS_TOKEN",
}
for _, k := range deprecatedNotifEnv {
    if os.Getenv(k) != "" {
        log.Printf("⚠️  %s is set but no longer used. Configure notifications via /admin/notifications.", k)
    }
}
```

If `os` and `log` aren't already imported in main.go, add them.

**Step 3: Remove fields from AppConfig**

In `backend/internal/config/config.go`:
- Delete `SMTPConfig` struct.
- Delete `SMTPConfig`, `TelegramBotToken`, `LINEChannelAccessToken` fields from `AppConfig`.
- Delete the loading lines (`SMTPConfig: SMTPConfig{...}` block, `TelegramBotToken: getEnv(...)`, `LINEChannelAccessToken: getEnv(...)`, and the `smtpPort, _ := strconv.Atoi(...)` line if no longer used).
- Remove `strconv` import if it's now unused.

**Step 4: Update template.env**

In `template.env`, delete the entire SMTP block and any TELEGRAM/LINE blocks. Replace with a single comment block:

```
# ----------------------------------------------------------------------------
# Notification providers (SMTP, LINE, Telegram, Slack, Discord, Teams, Webhook)
# are configured via the admin web UI at /admin/notifications after first
# login. No env vars are needed for them.
# ----------------------------------------------------------------------------
```

**Step 5: Build & verify**

```bash
cd backend && go build ./...
go test ./...
```

Expected: clean build and all tests pass. The notifier registry tests should still pass; nothing else should reference `cfg.SMTPConfig`, etc.

If a stale reference appears, grep:

```bash
grep -rn "cfg\.SMTPConfig\|cfg\.TelegramBotToken\|cfg\.LINEChannelAccessToken" backend/
```

Should return nothing.

**Step 6: Commit**

```bash
git add backend/cmd/server/main.go backend/internal/config/config.go template.env
git commit -m "feat(config): remove env-based notification provider seeding

All notification provider configuration now lives in the database and is
managed via /admin/notifications. Server logs a deprecation warning if
the legacy env vars are still set."
```

---

### Task 6: Filter incomplete providers in `apiAvailableProviders`

**Files:**
- Modify: `backend/internal/api/web/notification_handlers.go`

**Step 1: Update the handler**

In `apiAvailableProviders`, after the `db.NewSelect()...Scan` that loads enabled providers, add a filter pass that drops any provider whose `ValidateProviderConfig` returns an error:

```go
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
```

(Replace the existing similar loop body in that handler.)

**Step 2: Build & verify**

```bash
cd backend && go build ./...
```

Expected: clean build.

**Step 3: Commit**

```bash
git add backend/internal/api/web/notification_handlers.go
git commit -m "feat(notifications): hide providers with incomplete config from users"
```

---

### Task 7: Add admin Test endpoint

**Files:**
- Modify: `backend/internal/api/web/notification_handlers.go`
- Modify: `backend/internal/api/web/router.go`

**Step 1: Add the handler**

Append to `backend/internal/api/web/notification_handlers.go`:

```go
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
		h.respondError(w, 500, "Test failed: "+err.Error())
		return
	}

	h.respondJSON(w, 200, map[string]string{"status": "ok"})
}
```

**Step 2: Wire the route**

In `backend/internal/api/web/router.go`, add a new line in the section near the other `notification-providers` routes:

```go
mux.HandleFunc(p+"/admin/notification-providers/", h.enableCORS(h.routeAdminProviderEndpoints))
```

Actually — the existing `apiAdminProviderUpdate` is already registered on `/admin/notification-providers/`. To avoid path-collision, replace that registration with a small dispatcher that distinguishes update (`PUT /{id}`) from test (`POST /{id}/test`):

```go
// Replace:
//   mux.HandleFunc(p+"/admin/notification-providers/", h.enableCORS(h.apiAdminProviderUpdate))
// With:
mux.HandleFunc(p+"/admin/notification-providers/", h.enableCORS(h.routeAdminProviderEndpoints))
```

Add this dispatcher in `notification_handlers.go`:

```go
// routeAdminProviderEndpoints multiplexes POST /{id}/test to apiAdminProviderTest
// and falls through to apiAdminProviderUpdate for everything else.
func (h *handler) routeAdminProviderEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/test") {
		h.apiAdminProviderTest(w, r)
		return
	}
	h.apiAdminProviderUpdate(w, r)
}
```

**Step 3: Build & verify**

```bash
cd backend && go build ./...
```

Expected: clean build.

**Step 4: Commit**

```bash
git add backend/internal/api/web/notification_handlers.go \
        backend/internal/api/web/router.go
git commit -m "feat(notifications): admin test endpoint for provider configurations

POST /api/v1/admin/notification-providers/{id}/test validates the
provider config plus a temporary user config (defaulting to the
admin's own email for email type) and sends a single test message.
Does not write to notification_logs."
```

---

### Task 8: Notifier unit tests

Each notifier gets a focused unit test using `httptest.NewServer` (HTTP-based) or a small in-process SMTP listener (email).

**Files (new):**
- `backend/internal/notifier/slack_test.go`
- `backend/internal/notifier/discord_test.go`
- `backend/internal/notifier/teams_test.go`
- `backend/internal/notifier/telegram_test.go`
- `backend/internal/notifier/line_test.go`
- `backend/internal/notifier/webhook_test.go`

(Email's `Send()` is harder to unit-test in-process because of the SMTP/STARTTLS/SSL handshake — defer to e2e with real credentials.)

**Step 1: Slack test**

Create `backend/internal/notifier/slack_test.go`:

```go
package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSlackValidateUserConfig(t *testing.T) {
	s := &SlackNotifier{}

	if err := s.ValidateUserConfig([]byte(`{"webhook_url":"https://hooks.slack.com/services/T/B/x"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := s.ValidateUserConfig([]byte(`{"webhook_url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := s.ValidateUserConfig([]byte(`{"webhook_url":"https://evil.com/x"}`)); err == nil {
		t.Fatal("non-slack host should fail")
	}
}

func TestSlackSendPostsExpectedPayload(t *testing.T) {
	var captured slackPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := &SlackNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := s.Send(context.Background(), SendOptions{
		UserConfig: cfg,
		Subject:    "Hello",
		Body:       "World",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if !strings.Contains(captured.Text, "Hello") || !strings.Contains(captured.Text, "World") {
		t.Fatalf("unexpected payload: %+v", captured)
	}
}

func TestSlackSendNon200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	s := &SlackNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := s.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"})
	if err == nil {
		t.Fatal("expected non-200 to surface as error")
	}
}
```

Note: `TestSlackValidateUserConfig` uses URLs starting with `https://hooks.slack.com/...` for the validation pass. The `Send` test bypasses that check by injecting `srv.URL` directly — the validator only runs in handlers, so unit-testing `Send` against a local mock is fine.

Run:

```bash
cd backend && go test ./internal/notifier/ -run TestSlack -v
```

Expected: 3 tests pass.

Commit:

```bash
git add backend/internal/notifier/slack_test.go
git commit -m "test(notifier): unit tests for slack send and validation"
```

**Step 2: Discord test**

Create `backend/internal/notifier/discord_test.go` modeled after slack — replace prefix with `https://discord.com/api/webhooks/` in the validate test, hit a local httptest server in the send test, and verify the captured body contains the subject and body. Use `map[string]string{}` to decode the JSON since discord uses `{"content": "..."}`.

```go
package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscordValidateUserConfig(t *testing.T) {
	d := &DiscordNotifier{}

	if err := d.ValidateUserConfig([]byte(`{"webhook_url":"https://discord.com/api/webhooks/123/abc"}`)); err != nil {
		t.Fatalf("valid url should pass: %v", err)
	}
	if err := d.ValidateUserConfig([]byte(`{"webhook_url":""}`)); err == nil {
		t.Fatal("empty url should fail")
	}
	if err := d.ValidateUserConfig([]byte(`{"webhook_url":"https://evil.com/"}`)); err == nil {
		t.Fatal("non-discord host should fail")
	}
}

func TestDiscordSendPostsContent(t *testing.T) {
	var captured map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	d := &DiscordNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	err := d.Send(context.Background(), SendOptions{
		UserConfig: cfg, Subject: "Hi", Body: "There",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if !strings.Contains(captured["content"], "Hi") || !strings.Contains(captured["content"], "There") {
		t.Fatalf("unexpected content: %v", captured)
	}
}

func TestDiscordSendNon2xxErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	d := &DiscordNotifier{}
	cfg := []byte(`{"webhook_url":"` + srv.URL + `"}`)
	if err := d.Send(context.Background(), SendOptions{UserConfig: cfg, Subject: "x", Body: "y"}); err == nil {
		t.Fatal("expected non-2xx to surface as error")
	}
}
```

Run, then commit:

```bash
cd backend && go test ./internal/notifier/ -run TestDiscord -v
git add backend/internal/notifier/discord_test.go
git commit -m "test(notifier): unit tests for discord send and validation"
```

**Step 3: Teams, Telegram, LINE, Webhook**

Repeat the same pattern for each. Each test file should cover:
- ValidateUserConfig: required field present / missing
- Send: 2xx success records the request body matching the expected schema
- Send: non-2xx surfaces as error

Schema reminders:
- **Teams**: payload contains `attachments[0].content.body` array with subject + body text. Decode into a generic `map[string]any` and walk to assert.
- **Telegram**: URL is `srv.URL + "/bot{token}/sendMessage"` — use a path matcher on the test server. Body is `{"chat_id", "text", "parse_mode"}`.
  - Note: telegram's `Send` constructs `https://api.telegram.org/bot...` directly, so a httptest server can't intercept it. **Solution:** add a package-private var `telegramAPIBase = "https://api.telegram.org"` and use it inside `Send`, then override in the test. Add this refactor in the test step.
- **LINE**: same problem as Telegram (hard-coded `https://api.line.me/v2/bot/message/push`). Same fix: introduce `lineAPIBase`. Test verifies `Authorization: Bearer <token>` header and payload `{to, messages: [{type:"text", text}]}`.
- **Webhook**: tests `secret_header` injection — set both header and value, verify `r.Header.Get(...)` matches; and missing-header case passes through without auth.

For each: write test, run, refactor `Send` if necessary to expose the API base, re-run, commit. One commit per provider.

**Step 4: Verify all pass**

```bash
cd backend && go test ./internal/notifier/...
```

Expected: all green.

---

## Phase 2 — Frontend foundation

### Task 9: Extend frontend `ConfigField` type

**Files:**
- Modify: `frontend/src/lib/types.ts`

**Step 1: Update the type**

```typescript
export interface FieldOption {
  value: string;
  label: string;
}

export interface ConfigField {
  key: string;
  label: string;
  type: string; // "text" | "password" | "number" | "url" | "select"
  required: boolean;
  placeholder: string;
  description?: string;
  help_url?: string;
  options?: FieldOption[];
  pattern?: string;
}
```

**Step 2: Verify the build**

```bash
cd frontend && npm run lint
```

Expected: clean. Type-check via `npm run build` is overkill at this point.

**Step 3: Commit**

```bash
git add frontend/src/lib/types.ts
git commit -m "feat(frontend): extend ConfigField type with description, help_url, options, pattern"
```

---

### Task 10: Add `maskWebhookURL` utility

**Files:**
- Create: `frontend/src/lib/utils.ts` (or extend if it already exists)
- Test: skipped — manual visual via Playwright e2e in Phase 6

**Step 1: Check if utils.ts exists**

```bash
ls frontend/src/lib/utils.ts 2>/dev/null || echo "create new"
```

**Step 2: Add the utility**

Create or append to `frontend/src/lib/utils.ts`:

```typescript
/**
 * Mask sensitive parts of a webhook-style URL while keeping enough prefix
 * for users to recognize which integration it belongs to.
 *
 * Examples:
 *   https://hooks.slack.com/services/T123/B456/xyz789
 *     -> https://hooks.slack.com/services/T***/B***/***
 *   https://discord.com/api/webhooks/12345/abcdef
 *     -> https://discord.com/api/webhooks/***/***
 */
export function maskWebhookURL(input: string): string {
  if (!input) return '';
  try {
    const url = new URL(input);
    const segments = url.pathname.split('/').filter(Boolean);
    const masked = segments.map((s) => {
      if (s.length <= 1) return s;
      // Keep at most 1 leading char, replace the rest with stars
      return s.charAt(0).match(/[A-Z]/i) ? `${s.charAt(0)}***` : '***';
    });
    return `${url.protocol}//${url.host}/${masked.join('/')}`;
  } catch {
    // Not a parseable URL — fall back to "front + ***"
    if (input.length <= 8) return '***';
    return `${input.slice(0, 8)}***`;
  }
}
```

**Step 3: Commit**

```bash
git add frontend/src/lib/utils.ts
git commit -m "feat(frontend): add maskWebhookURL utility"
```

---

### Task 11: Add `useTestProviderConfigMutation` to apiSlice

**Files:**
- Modify: `frontend/src/lib/features/apiSlice.ts`

**Step 1: Add the mutation**

Find the existing notification-related mutations and add (after `useTestChannel`):

```typescript
testProviderConfig: builder.mutation<
  { status: string },
  { providerId: string; userConfig: Record<string, unknown>; testMessage?: string }
>({
  query: ({ providerId, userConfig, testMessage }) => ({
    url: `/admin/notification-providers/${providerId}/test`,
    method: 'POST',
    body: { user_config: userConfig, test_message: testMessage ?? '' },
  }),
}),
```

Add `useTestProviderConfigMutation` to the exported hooks list.

**Step 2: Lint**

```bash
cd frontend && npm run lint
```

**Step 3: Commit**

```bash
git add frontend/src/lib/features/apiSlice.ts
git commit -m "feat(frontend): add useTestProviderConfigMutation"
```

---

## Phase 3 — Frontend admin page redesign

### Task 12: Split admin page into Provider Configurations + Channel Types zones

**Files:**
- Modify: `frontend/src/app/admin/notifications/page.tsx`

**Step 1: Categorize providers**

Inside the component, after `providers` is loaded, categorize them by whether they have provider-side fields:

```tsx
const providerConfigured = (providers ?? []).filter(
  (p) => p.provider_config_fields && p.provider_config_fields.length > 0
);
const channelTypeOnly = (providers ?? []).filter(
  (p) => !p.provider_config_fields || p.provider_config_fields.length === 0
);
```

**Step 2: Render two sections**

Replace the single flat list with two `<section>` blocks, each with an explanatory header. The Provider Configurations section uses the existing card markup (gear, expand, form). The Channel Types section uses a simpler card body that lists what users will configure on their side.

Pseudocode for the Channel Types card:

```tsx
<div className="...">
  <header>{provider.name} <Toggle label={provider.enabled ? 'Available to Users' : 'Hidden from Users'} /></header>
  <p className="text-xs">
    No admin-side configuration needed. Users connect their own destination on
    My Notifications. Required user fields:{' '}
    <strong>
      {(provider.user_config_fields ?? []).map((f) => f.label).join(', ') || 'None'}
    </strong>.
  </p>
</div>
```

Both section headers display a short description matching the design doc:

- Provider Configurations: *"Configure shared infrastructure that all users will connect to."*
- Channel Types: *"No admin-side configuration. Toggle controls whether this destination type is offered to users."*

**Step 3: Visual check**

Browser at `http://localhost/admin/notifications` → expect two zones, three cards in the top zone (email, telegram, line), four cards in the bottom zone.

If the dev server isn't running, rebuild:

```bash
cd frontend && npm run build
docker compose up -d --build frontend
```

Or run dev:

```bash
cd frontend && npm run dev
```

**Step 4: Commit**

```bash
git add frontend/src/app/admin/notifications/page.tsx
git commit -m "feat(frontend): split admin notifications page into provider/channel-type zones"
```

---

### Task 13: Render select fields, descriptions, helpURLs

**Files:**
- Modify: `frontend/src/app/admin/notifications/page.tsx`

**Step 1: Update `renderConfigField`**

In the existing `renderConfigField` function, add a `select` branch and render description / helpURL below the input for all field types:

```tsx
const renderConfigField = (providerId: string, field: ConfigField) => {
  const value = configForms[providerId]?.[field.key] ?? '';
  const passwordKey = `${providerId}-${field.key}`;

  return (
    <div key={field.key}>
      <label className="...">
        {field.label} {field.required && <span className="text-red-500">*</span>}
        {field.help_url && (
          <a href={field.help_url} target="_blank" rel="noreferrer"
             className="ml-2 text-[10px] underline text-green-600">
            → How to get this
          </a>
        )}
      </label>

      {field.type === 'select' ? (
        <select
          value={String(value)}
          onChange={(e) => updateConfigField(providerId, field.key, e.target.value)}
          className="...">
          <option value="">— select —</option>
          {(field.options ?? []).map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
      ) : field.type === 'password' ? (
        /* existing password input */
      ) : (
        /* existing generic input */
      )}

      {field.description && (
        <p className="mt-1 text-[10px] text-green-700/70">{field.description}</p>
      )}
    </div>
  );
};
```

**Step 2: Visual check**

Open Email card → Encryption is now a dropdown with three options, fields show descriptions below.

**Step 3: Commit**

```bash
git add frontend/src/app/admin/notifications/page.tsx
git commit -m "feat(frontend): render select fields, descriptions, and helpURLs in admin form"
```

---

### Task 14: Status chip + conditional toggle behavior

**Files:**
- Modify: `frontend/src/app/admin/notifications/page.tsx`

**Step 1: Compute provider status client-side**

Add a small helper:

```tsx
function providerStatus(p: NotificationProvider): 'configured' | 'incomplete' | 'hidden' {
  if (!p.enabled) return 'hidden';
  const fields = p.provider_config_fields ?? [];
  const cfg = (p.config ?? {}) as Record<string, unknown>;
  const incomplete = fields.some(
    (f) => f.required && (cfg[f.key] === undefined || cfg[f.key] === '' || cfg[f.key] === null)
  );
  return incomplete ? 'incomplete' : 'configured';
}
```

**Step 2: Render the chip on each card**

Add a small chip element next to the provider name with three variants — green Configured, amber Incomplete, gray Hidden. (Channel Types cards don't have chip — they just have the toggle.)

**Step 3: Block toggling-on when incomplete**

In `handleToggleEnabled`, before calling the mutation:

```tsx
const handleToggleEnabled = async (provider: NotificationProvider) => {
  // Going from disabled -> enabled: block if required fields missing.
  if (!provider.enabled && providerStatus({ ...provider, enabled: true }) === 'incomplete') {
    setErrorMsg('Configure required fields first');
    setTimeout(() => setErrorMsg(null), 3000);
    return;
  }
  try {
    await updateProvider({ id: provider.id, enabled: !provider.enabled }).unwrap();
    /* ... */
  }
};
```

**Step 4: Visual check**

- Empty Email card → chip shows ⚪ Hidden (because enabled=false in DB right now), or 🟡 Incomplete (because enabled=true but config={} per current dev DB state).
- Try clicking the toggle on Incomplete → see toast "Configure required fields first", toggle does not flip.
- Fill in Email completely + save → chip should turn 🟢 Configured.

**Step 5: Commit**

```bash
git add frontend/src/app/admin/notifications/page.tsx
git commit -m "feat(frontend): show provider status chip and block enable when incomplete"
```

---

### Task 15: Test modal for Provider Configurations

**Files:**
- Modify: `frontend/src/app/admin/notifications/page.tsx`

**Step 1: Add modal state**

```tsx
const [testingProvider, setTestingProvider] = useState<NotificationProvider | null>(null);
const [testUserConfig, setTestUserConfig] = useState<Record<string, unknown>>({});
const [testResult, setTestResult] = useState<
  { kind: 'success' } | { kind: 'error'; message: string } | null
>(null);
const [testProviderConfig, { isLoading: testing }] = useTestProviderConfigMutation();
```

**Step 2: Hydrate from localStorage when opening**

```tsx
const openTestModal = (provider: NotificationProvider) => {
  const saved = localStorage.getItem(`secra:test:provider:${provider.type}`);
  setTestUserConfig(saved ? JSON.parse(saved) : {});
  setTestResult(null);
  setTestingProvider(provider);
};
```

**Step 3: Render the modal**

```tsx
{testingProvider && (
  <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-6"
       onClick={() => setTestingProvider(null)}>
    <div onClick={(e) => e.stopPropagation()}
         className="bg-black border border-green-500 max-w-lg w-full p-6">
      <h3 className="text-sm font-black uppercase mb-4">
        Test {testingProvider.name}
      </h3>

      {testingProvider.type === 'email' && (testingProvider.user_config_fields ?? []).length === 0 ? (
        <p className="text-xs text-green-800 mb-4">
          The test message will be sent to your admin account email.
        </p>
      ) : (
        <div className="space-y-3 mb-4">
          {(testingProvider.user_config_fields ?? []).map((field) =>
            renderConfigField('__test', field) /* reuse renderer with __test bucket */
          )}
        </div>
      )}

      {testResult?.kind === 'error' && (
        <div className="text-xs text-red-400 mb-4">{testResult.message}</div>
      )}
      {testResult?.kind === 'success' && (
        <div className="text-xs text-green-400 mb-4">✓ Test sent successfully</div>
      )}

      <div className="flex gap-3">
        <button
          onClick={async () => {
            try {
              const cfg = testingProvider.type === 'email'
                ? {}
                : (configForms['__test'] ?? {});
              await testProviderConfig({
                providerId: testingProvider.id,
                userConfig: cfg,
              }).unwrap();
              localStorage.setItem(
                `secra:test:provider:${testingProvider.type}`,
                JSON.stringify(cfg)
              );
              setTestResult({ kind: 'success' });
            } catch (err: any) {
              setTestResult({ kind: 'error', message: err.data?.error || 'Test failed' });
            }
          }}
          disabled={testing}
          className="bg-green-500 hover:bg-green-400 text-black font-black py-2 px-6 uppercase text-xs">
          {testing ? 'Sending…' : 'Send Test'}
        </button>
        <button onClick={() => setTestingProvider(null)}
                className="border border-green-900 text-green-800 py-2 px-6 uppercase text-xs">
          Close
        </button>
      </div>
    </div>
  </div>
)}
```

Use `configForms['__test']` as the bucket so `renderConfigField` works without modification — there's nothing magic about that key; it just isolates from real provider IDs.

**Step 4: Add Test button to Provider Configurations cards**

In each provider card header (Provider Configurations zone only), add a Test button next to the gear:

```tsx
<button
  onClick={() => openTestModal(provider)}
  disabled={providerStatus(provider) !== 'configured'}
  className="...">
  Test
</button>
```

Disabled when status is not `configured` — admin must save valid config before testing.

**Step 5: Visual check**

Open Email's Test modal → modal opens, info banner shows "send to admin account email", Send Test button. With current empty config the Test button should be disabled.

**Step 6: Commit**

```bash
git add frontend/src/app/admin/notifications/page.tsx
git commit -m "feat(frontend): admin test modal for provider configurations"
```

---

## Phase 4 — Frontend user page

### Task 16: Email banner, filtered list, connect form changes

**Files:**
- Modify: `frontend/src/app/my/notifications/page.tsx`

**Step 1: Replace "No additional configuration needed" with email banner**

In the Connect form section, change the email-special-case copy:

```tsx
{(provider.user_config_fields ?? []).length === 0 ? (
  provider.type === 'email' && user ? (
    <div className="border border-green-900/50 p-3 mb-4 text-[11px] text-green-600">
      ✉ Notifications for this provider will be delivered to your account
      email: <strong className="text-green-400">{user.email}</strong>. To
      change this, update your email in <em>Profile</em>.
    </div>
  ) : (
    <p className="text-xs text-green-900 italic mb-4">No additional configuration needed.</p>
  )
) : (
  /* existing dynamic field render */
)}
```

(`user` already comes from `useGetMeQuery()`.)

**Step 2: Add description / helpURL to user-side fields**

The same `renderConfigField` function on this page needs the description / helpURL render path — copy from Task 13.

**Step 3: Visual check**

User page → Email card "Connect" → see banner with `<your email>` instead of broken-looking copy.

**Step 4: Commit**

```bash
git add frontend/src/app/my/notifications/page.tsx
git commit -m "feat(frontend): email banner + field metadata on user notifications page"
```

---

### Task 17: Mask webhook URLs in channel summaries

**Files:**
- Modify: `frontend/src/app/my/notifications/page.tsx`

**Step 1: Update `getConfigSummary`**

```tsx
import { maskWebhookURL } from '@/lib/utils';

const SECRET_KEYS = new Set(['webhook_url', 'url', 'secret_value', 'channel_access_token', 'bot_token']);

const getConfigSummary = (config: Record<string, unknown>) => {
  const entries = Object.entries(config).filter(([, v]) => v !== '' && v != null);
  if (entries.length === 0) return 'No configuration';

  return entries.map(([k, v]) => {
    const raw = String(v);
    const display = SECRET_KEYS.has(k)
      ? raw.startsWith('http') ? maskWebhookURL(raw) : '***'
      : raw.length > 30 ? `${raw.slice(0, 27)}...` : raw;
    return `${k}: ${display}`;
  }).join(', ');
};
```

**Step 2: Email channels show recipient instead of empty config**

Email channels have `config: {}`, so `getConfigSummary` returns "No configuration". Change the channel card body:

```tsx
<div className="text-[10px] text-green-900 mt-0.5 max-w-md truncate">
  {provider?.type === 'email' && user
    ? `→ ${user.email}`
    : getConfigSummary(channel.config)}
</div>
```

**Step 3: Visual check**

User page → connect a Slack channel with a real-looking webhook URL → summary line shows masked form. Email channel shows `→ <user.email>`.

**Step 4: Commit**

```bash
git add frontend/src/app/my/notifications/page.tsx
git commit -m "feat(frontend): mask secrets and show email recipient in channel summaries"
```

---

## Phase 5 — Documentation sync

### Task 18: Update README, CLAUDE.md, template.env

**Files:**
- Modify: `README.md`
- Modify: `CLAUDE.md` (project root, currently untracked — leave it untracked unless owner asks)
- Modify: `template.env` (already updated in Task 5)

**Step 1: Update README's Email Notification Settings**

In `README.md`, locate the `<details><summary>📧 <strong>Email Notification Settings</strong></summary>` block and replace the entire block with:

```markdown
<details>
<summary>📧 <strong>Notification Providers</strong></summary>

Notification providers (Email/SMTP, Slack, Discord, Teams, Telegram, LINE,
generic Webhook) are configured via the **admin web UI** at
`/admin/notifications` after first login. There are no env vars for them.

The admin page is split into two zones:

- **Provider Configurations** — for providers that have admin-side
  credentials (Email/SMTP, Telegram, LINE). Configure once; users will
  receive notifications using these credentials.
- **Channel Types** — for providers that only need user-side credentials
  (Slack, Discord, Teams, Webhook). Toggle controls whether the type is
  offered to users; users supply their own webhook URL or token.

Each provider supports a one-click **Test** button that validates the
configuration without sending real CVE data to subscribers.

</details>
```

**Step 2: Verify the build**

`README.md` is markdown — no build needed. Visually scan with:

```bash
grep -B1 -A2 "Notification Providers" README.md
```

**Step 3: Commit**

```bash
git add README.md
git commit -m "docs(readme): notification providers are configured via the admin UI now"
```

---

## Phase 6 — End-to-end verification

### Task 19: Playwright `@no-creds` Python suite

**Files:**
- Create: `tests/e2e/notifications_test.py`
- Modify: `tests/e2e/pyproject.toml` (add pytest markers if needed)

**Step 1: Bootstrap pytest-playwright**

```bash
cd tests/e2e && uv sync && uv run playwright install chromium
```

**Step 2: Add the test file**

Create `tests/e2e/notifications_test.py`:

```python
import pytest
from playwright.sync_api import Page, expect

BASE_URL = "http://localhost"
ADMIN_USER = "admin"
ADMIN_PASS = "admin"


def login(page: Page, username: str = ADMIN_USER, password: str = ADMIN_PASS):
    page.goto(f"{BASE_URL}/login")
    page.locator('input[type="text"]').fill(username)
    page.locator('input[type="password"]').fill(password)
    page.get_by_role("button", name="INITIALIZE_LOGIN").click()
    page.wait_for_url(BASE_URL + "/")


@pytest.mark.no_creds
def test_admin_page_split_into_two_zones(page: Page):
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    expect(page.get_by_text("PROVIDER CONFIGURATIONS", exact=False)).to_be_visible()
    expect(page.get_by_text("CHANNEL TYPES", exact=False)).to_be_visible()


@pytest.mark.no_creds
def test_email_encryption_is_dropdown(page: Page):
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Expand the Email card
    page.get_by_text("EMAIL", exact=False).first.click()
    encryption = page.locator('select').filter(has_text="STARTTLS")
    expect(encryption).to_be_visible()
    expect(encryption.locator("option")).to_have_count(4)  # placeholder + 3 real options


@pytest.mark.no_creds
def test_toggling_incomplete_provider_shows_toast(page: Page):
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Find an Email row that's currently disabled and try to enable it
    email_card = page.locator(":has(>:text('EMAIL'))").first
    toggle = email_card.get_by_role("button", name="Disabled")
    if toggle.count() == 0:
        pytest.skip("Email already enabled; skipping toggle-block test")
    toggle.click()

    expect(page.get_by_text("Configure required fields first")).to_be_visible()


@pytest.mark.no_creds
def test_user_email_banner_shows_account_email(page: Page):
    login(page)
    page.goto(f"{BASE_URL}/my/notifications")

    # Click Connect on the Email card if it's available
    email_connect = page.locator(":has(>:text('EMAIL'))").get_by_role("button", name="Connect")
    if email_connect.count() == 0:
        pytest.skip("Email provider not visible to users (likely incomplete config)")
    email_connect.first.click()

    expect(page.get_by_text("delivered to your account email")).to_be_visible()


@pytest.mark.no_creds
def test_channel_types_zone_shows_no_admin_form(page: Page):
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Slack is in the Channel Types zone, expanding should show explanatory copy
    slack_card = page.locator(":has(>:text('SLACK'))").first
    slack_card.locator('button').filter(has_text="").last.click()  # gear icon
    expect(page.get_by_text("No admin-side configuration needed", exact=False)).to_be_visible()
```

Add a `[tool.pytest.ini_options]` block to `tests/e2e/pyproject.toml`:

```toml
[tool.pytest.ini_options]
markers = [
  "no_creds: tests that don't need external service credentials",
  "with_creds: tests that need real SMTP/Slack/etc credentials",
]
```

**Step 3: Run the suite against the running stack**

Make sure the worktree's stack is running first:

```bash
cd /Users/jackychang/projects/secra/.claude/worktrees/notification-redesign
make docker-up
```

Then:

```bash
cd tests/e2e && uv run pytest -m no_creds -v
```

Expected: 5 tests pass. If any selector fails because the existing dev DB has different state (e.g. Email already enabled with existing config), the assertions guard with `pytest.skip()`.

**Step 4: Commit**

```bash
git add tests/e2e/notifications_test.py tests/e2e/pyproject.toml
git commit -m "test(e2e): @no-creds Playwright suite for notification UI"
```

---

## Phase 7 — Wrap up

### Task 20: Final verification

**Step 1: Full backend test sweep**

```bash
cd backend && go test ./...
```

Expected: all green.

**Step 2: Frontend lint**

```bash
cd frontend && npm run lint && npm run build
```

Expected: clean build.

**Step 3: e2e**

```bash
cd tests/e2e && uv run pytest -m no_creds -v
```

Expected: all green.

**Step 4: Manual screenshot pass**

Capture admin and user pages with Playwright MCP to confirm the design doc's "before/after" intent is visually realized:

- `/admin/notifications` — two zones, status chips, encryption dropdown, Test button on Email/Telegram/LINE.
- `/my/notifications` — Email card has connect-to-account-email banner; connecting a Slack channel masks the webhook URL.

(Screenshots are not committed — `.gitignore` already excludes them.)

**Step 5: Final commit if anything else changed**

```bash
git status
```

If changes remain (likely none), commit them with a descriptive message.

**Step 6: Hand off**

Report to owner:

- Branch `worktree-notification-redesign` is ready.
- All Phase 1–6 tasks merged and tests pass.
- Owner provides real credentials → run `@with_creds` suite when added later.
- When owner approves: merge back into `feature/multi-channel-notifications` per `superpowers:finishing-a-development-branch`.

---

## Skills referenced

- @superpowers:test-driven-development — every backend logic change has a test-first cycle.
- @superpowers:executing-plans — use this skill to drive task-by-task execution of this plan.
- @superpowers:verification-before-completion — never claim a task done without running its verification command.
- @superpowers:finishing-a-development-branch — final wrap-up after Task 20.
