# Notification System Redesign — Design Doc

**Date:** 2026-05-06
**Status:** Approved, ready for implementation
**Branch (planned):** `feature/notification-redesign` (worktree-isolated)

## Background

The notification subsystem (added on `feature/multi-channel-notifications`) ships seven providers with a schema-driven dynamic-form architecture, but the user-facing UX makes the system look unfinished:

- The admin-side Email form opens with six empty fields even though `.env` has SMTP credentials, because the env-seed only runs once on first startup.
- Discord/Slack/Teams/Webhook (user-only providers) display *"No configuration fields defined"* in the admin panel — read by admins as "broken / unimplemented."
- The user-side Email "Connect" form shows *"No additional configuration needed"*, looking like a half-built screen.
- The `Enabled / Disabled` toggle on the admin page is easily mistaken for "I want to receive this notification" rather than "make this provider available to users."
- `apiTestChannel` does not perform the email-specific `to: user.email` injection that the dispatcher does, so any "Test" of an email channel deterministically fails.
- SMTP encryption is a free-text input.
- Admin has no way to verify SMTP / Telegram / LINE provider credentials without first asking a user to create a channel.

## Strategic Direction (from owner)

1. **Configuration boundary:** env files only carry "system-self" settings (DB, JWT, NVD URL, default admin/pwd, scheduler). All notification-provider configuration moves to the admin WebUI.
2. **Test coverage:** every provider must be testable from the WebUI — admin-side for split providers, user-side for all providers.
3. **Schema fidelity:** each provider has its own configuration schema and should render as a meaningfully distinct form, with help text and proper input types.
4. **Toggle semantics:** the admin's per-provider toggle must clearly mean "available to users to use," not "I want to receive this notification."

## Design

### Section 1 — Backend changes

**1.1 Remove env-based seeding.**
- Delete `seedNotificationProviders` (`backend/cmd/server/main.go`) entirely.
- Delete `SMTPConfig`, `TelegramBotToken`, `LINEChannelAccessToken` from `backend/internal/config/config.go`.
- Remove the `SMTP_*`, `TELEGRAM_BOT_TOKEN`, `LINE_CHANNEL_ACCESS_TOKEN` blocks from `template.env`.
- On startup, log a deprecation warning if any of the now-unused env vars are still set.

**1.2 Migration 010 — seed seven empty provider rows.**
- New file: `backend/migrations/v0/010_seed_notification_provider_types.up.sql`.
- INSERT one row per type (`email`, `slack`, `discord`, `telegram`, `line`, `teams`, `webhook`) with `enabled=false` and `config='{}'::jsonb`, guarded by `ON CONFLICT (type) DO NOTHING`.
- Down migration deletes only those seven types when their `config = '{}'::jsonb` (avoids destroying admin-supplied configuration on rollback).

**1.3 `ConfigField` schema extension.**
File: `backend/internal/notifier/notifier.go`.

```go
type ConfigField struct {
    Key         string
    Label       string
    Type        string        // text | password | number | url | select
    Required    bool
    Placeholder string
    Description string         // new — short explanatory paragraph below input
    HelpURL     string         // new — link target for "How to get this"
    Options     []FieldOption  // new — only used when Type == "select"
    Pattern     string         // new — regex hint for client-side validation
}

type FieldOption struct {
    Value string
    Label string
}
```

Each notifier's `ProviderConfigFields` / `UserConfigFields` is rewritten to use the new fields:

- **Email** — encryption becomes `Type: "select"` with options `STARTTLS / SSL / NONE`. Each field gets a description.
- **Telegram** — Bot Token gets `HelpURL: https://core.telegram.org/bots#how-do-i-create-a-bot`. Chat ID gets a description explaining how to discover it.
- **LINE** — Channel Access Token gets `HelpURL: https://developers.line.biz/console/`. User ID gets a description.
- **Slack** — webhook URL gets a description and a help URL pointing at Slack's Incoming Webhooks docs.
- **Discord / Teams** — webhook URL gets descriptions and respective help URLs.
- **Webhook** — fields get descriptions explaining the secret-header pattern.

**1.4 Admin Test endpoint.**
- New route: `POST /api/v1/admin/notification-providers/{id}/test`
- Body: `{ user_config: <json>, test_message?: string }`
- Behavior:
  - Verifies `role == admin`.
  - Loads the provider, runs `ValidateProviderConfig(provider.Config)`.
  - Runs `ValidateUserConfig(req.user_config)`.
  - Calls `notifier.Send` with both configs and a "SECRA admin test" subject/body.
  - Does **not** write to `notification_logs` (admin debug; avoids audit-log pollution).
- Returns 200 / 400 / 500 with the underlying error message in the response body so the UI can surface it verbatim.

**1.5 Email test injection fix.**
- `apiTestChannel` performs the same `{ to: user.email }` injection that `Dispatcher.SendToUser` does for `provider.Type == "email"`.
- Extract the injection helper into `internal/notifier` (or `internal/api/web`) so dispatcher and handler share one implementation.

**1.6 Filter incomplete providers from the user list.**
- `apiAvailableProviders` returns a provider only when `enabled=true` AND `ValidateProviderConfig(config) == nil`.
- This prevents users from connecting to providers whose admin-side configuration is missing.

**1.7 Backend unit tests.**
- One `*_test.go` per notifier (`email_test.go`, `slack_test.go`, …).
- For each: 3+ cases — valid config + send, missing required field, network failure.
- Use `httptest.NewServer` for HTTP-based notifiers; mock SMTP via a small `net.Listen` dialogue for the email STARTTLS / SSL / NONE branches.

**1.8 Backend handler module tests.**
- `notification_handlers_test.go` — mock notifier registry + use the existing test DB pattern (sqlite or testcontainers, whichever the existing `dispatcher_test.go` uses; we will sync with the current convention).
- Cases: admin test endpoint (auth, validation, success); user channel test (email injection, non-email passthrough); available-providers filter behavior.

### Section 2 — Admin page redesign (`/admin/notifications`)

**2.1 Section split.** The page is divided into two zones:

- **Provider Configurations** — providers that have admin-side schemas (`email`, `telegram`, `line`). Each card shows the dynamic form, status chip, toggle, settings gear, and Test button.
- **Channel Types** — providers without admin schemas (`slack`, `discord`, `teams`, `webhook`). Each card has only a toggle and an explanatory paragraph listing the user-side fields users will configure.

A short paragraph at the top of each zone explains the meaning of the toggles in that zone.

**2.2 Status chips.**
- 🟢 **Configured** — `enabled=true` AND `ValidateProviderConfig(config) == nil`.
- 🟡 **Incomplete** — `enabled=true` BUT validation failed.
- ⚪ **Hidden** — `enabled=false`.

**2.3 Toggle semantics and labels.**
- Provider Configurations zone: label `Active / Inactive`. Clicking when validation fails surfaces a toast: *"Configure required fields first"*. The toggle does not flip.
- Channel Types zone: label `Available to Users / Hidden from Users`. Always toggles.

**2.4 Form rendering upgrades.**
- `select` fields render as native `<select>` elements.
- Each field shows its `Description` as muted text below the input.
- `HelpURL`, when present, renders as a small `→ How to get this` link beside the label.
- Password fields keep their show/hide eye toggle.
- The "No configuration fields defined" placeholder for Channel Types is replaced with: *"This provider type has no admin-side configuration. Users will configure their own destination on My Notifications. Required user fields: <comma-separated list of labels>."*

**2.5 Test modal flow (Provider Configurations zone only).**
- Each card has a **Test** button next to the gear.
- Clicking it opens a modal that renders the provider's `user_config_fields` as a temporary destination form (e.g. test recipient email, test chat_id, test user_id).
- The modal pre-fills values from `localStorage` keyed `secra:test:provider:{type}`.
- "Send Test" calls the new admin test endpoint. Success → green toast; failure → red banner inside the modal showing the backend's error message verbatim.

### Section 3 — User page redesign (`/my/notifications`)

**3.1 Available Providers list filtering.**
- The list now also filters out providers whose admin-side `ValidateProviderConfig` is failing (handled server-side per 1.6).

**3.2 Stronger "Requires:" hint.**
- For each available provider, the hint shows label + description. Email is special-cased to display: *"Notifications will be sent to your account email: \<user.email\>. Update your email in Profile if you want to change this."*

**3.3 Connect form upgrades.**
- Render `Description` and `HelpURL` for each field.
- For Email (no user fields): replace the *"No additional configuration needed."* line with a banner showing the user's account email and explaining where to change it. Save & Connect remains a single click.

**3.4 Already-connected channel cards.**
- `getConfigSummary` masks long URLs / tokens. For example, `webhook_url` displays as `https://hooks.slack.com/services/T***/B***/***` — the prefix domain is preserved, the secrets are starred.
- Email channels display `→ <user.email>` instead of the raw config object.
- The Test button works for all seven provider types after the email injection fix lands.

**3.5 Frontend infrastructure.**
- `frontend/src/lib/types.ts` — extend `ConfigField` with `description?`, `help_url?`, `options?`, `pattern?`.
- `frontend/src/lib/utils.ts` — add `maskWebhookURL(url)`.
- `frontend/src/lib/features/apiSlice.ts` — add `useTestProviderConfigMutation` for the admin test endpoint.

### Section 4 — Testing strategy

**Backend unit tests** — see 1.7. Each notifier hits a `httptest` mock or a small `net.Listen` SMTP dialogue.

**Backend handler module tests** — see 1.8. Sync with the test-DB convention used by the existing `dispatcher_test.go`.

**No frontend component tests.** UI behavior is validated via Playwright.

**Playwright end-to-end suites in `tests/e2e/notifications.spec.ts`:**

1. **`@no-creds` — runs in CI without external credentials.**
   - Admin login → page renders two zones with the right counts.
   - Encryption dropdown shows three options (STARTTLS / SSL / NONE).
   - Toggling on with empty SMTP fields surfaces the toast and does not flip.
   - Filling SMTP completely → chip turns green and toggle activates.
   - User page Email card shows the account-email banner.
   - Connecting an email channel adds a row to *My Channels* whose summary is `→ <user.email>`.
   - Webhook channels display masked URLs.

2. **`@with-creds` — runs locally when the owner provides real credentials.**
   - Real SMTP → admin Test modal succeeds; user Test button delivers an actual mail.
   - LINE / Telegram / Slack / Discord / Teams / Webhook each verified once.
   - Credentials read from environment variables (`SECRA_TEST_SMTP_HOST`, etc.); missing vars cause the case to skip rather than fail.

**Test commands.**
- `cd backend && make test` — unit + module tests.
- `cd tests/e2e && npx playwright test --grep '@no-creds'` — CI flow.
- `cd tests/e2e && npx playwright test --grep '@with-creds'` — owner-driven verification.

### Section 5 — Migration, rollout, breaking changes

**Impact on existing deployments.**

| Pre-existing state | Behavior after upgrade |
|---|---|
| `.env` carries `SMTP_*` / `TELEGRAM_*` / `LINE_*` | Vars are ignored; startup logs a deprecation warning. |
| `notification_providers` row exists with `config != {}` | Preserved (migration 010 uses `ON CONFLICT DO NOTHING`). |
| Row exists but `config = {}` (current dev DB state) | Stays `enabled=true` and renders 🟡 Incomplete; admin completes the form via the WebUI. |
| Fresh deployment, no rows | Migration 010 inserts seven disabled+empty rows. |

**Startup deprecation logging.**

```go
deprecated := []string{
    "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS",
    "SMTP_FROM", "SMTP_ENCRYPTION",
    "TELEGRAM_BOT_TOKEN", "LINE_CHANNEL_ACCESS_TOKEN",
}
for _, k := range deprecated {
    if os.Getenv(k) != "" {
        log.Printf("⚠️  %s is set but no longer used. Configure via /admin/notifications.", k)
    }
}
```

**Documentation sync.**
- `template.env` — strip the SMTP / TELEGRAM / LINE blocks, leave a comment block pointing at `/admin/notifications`.
- `README.md` — rewrite the "Email Notification Settings" subsection; add a new "Notification System" section explaining the two-tier provider/channel model and the test buttons.
- `CLAUDE.md` — update the notification-system section to reflect the new admin/user split and the Active/Available-to-Users distinction.

**Implementation order (recommended).**
1. Backend `ConfigField` extension and per-notifier rewrites.
2. Email test injection fix + helper extraction.
3. New admin test endpoint.
4. Migration 010.
5. Remove env-seed and the corresponding config struct fields.
6. Backend unit tests.
7. Backend handler module tests.
8. Frontend types + apiSlice changes.
9. Admin page restructure (zones, chips, toggle behavior, Test modal).
10. User page changes (banner, filtering, masking).
11. `template.env` / `README.md` / `CLAUDE.md` updates.
12. Playwright `@no-creds` suite.
13. Owner provides credentials → run `@with-creds` suite.

**Workspace.**
Implementation runs in a worktree-isolated branch off `feature/multi-channel-notifications`. The same dev database is shared with the main checkout — migration 010 is purely additive (`ON CONFLICT DO NOTHING`), so the owner's existing data stays usable from either checkout.
