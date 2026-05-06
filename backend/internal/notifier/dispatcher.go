package notifier

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"gitlab.com/jacky850509/secra/internal/model"
)

// Dispatcher sends notifications through all enabled channels for a user.
type Dispatcher struct {
	db       *bun.DB
	registry *Registry
}

// NewDispatcher creates a new Dispatcher with the given database and registry.
func NewDispatcher(db *bun.DB, registry *Registry) *Dispatcher {
	return &Dispatcher{db: db, registry: registry}
}

// SendToUser sends a notification to all enabled channels for the given user.
func (d *Dispatcher) SendToUser(ctx context.Context, userID string, subject, body string, cves []model.CVE) {
	var channels []model.NotificationChannel
	err := d.db.NewSelect().
		Model(&channels).
		Relation("Provider").
		Where("notification_channel.user_id = ? AND notification_channel.enabled = true", userID).
		Scan(ctx)
	if err != nil {
		log.Printf("dispatcher: failed to query channels for user %s: %v", userID, err)
		return
	}

	for _, ch := range channels {
		if ch.Provider == nil || !ch.Provider.Enabled {
			continue
		}

		n, err := d.registry.Get(ch.Provider.Type)
		if err != nil {
			log.Printf("dispatcher: no notifier for provider type %q: %v", ch.Provider.Type, err)
			continue
		}

		opts := SendOptions{
			ProviderConfig: ch.Provider.Config,
			UserConfig:     ch.Config,
			Subject:        subject,
			Body:           body,
			CVEs:           cves,
		}

		// Special case for email: inject user's email as the "to" field.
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

		d.sendWithRetry(ctx, n, ch, opts)
	}
}

// sendWithRetry attempts to send a notification up to 3 times with exponential backoff.
func (d *Dispatcher) sendWithRetry(ctx context.Context, n Notifier, channel model.NotificationChannel, opts SendOptions) {
	const maxAttempts = 3
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt)) * time.Second // 2s, 4s
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				lastErr = ctx.Err()
				break
			}
		}

		err := n.Send(ctx, opts)
		if err == nil {
			d.saveLog(ctx, channel.ID, "success", attempt+1, "")
			return
		}
		lastErr = err
		log.Printf("dispatcher: attempt %d/%d failed for channel %s: %v", attempt+1, maxAttempts, channel.ID, err)
	}

	d.saveLog(ctx, channel.ID, "failed", maxAttempts, lastErr.Error())
}

// saveLog inserts a notification log entry.
func (d *Dispatcher) saveLog(ctx context.Context, channelID uuid.UUID, status string, attempts int, errMsg string) {
	logEntry := &model.NotificationLog{
		ChannelID:   channelID,
		Status:      status,
		Attempts:    attempts,
		MaxAttempts: 3,
		Error:       errMsg,
		SentAt:      time.Now(),
	}
	if _, err := d.db.NewInsert().Model(logEntry).Exec(ctx); err != nil {
		log.Printf("dispatcher: failed to save notification log: %v", err)
	}
}

// ProcessCVEBatch finds all users with immediate notification frequency whose
// subscriptions match the given CVEs, and sends notifications to them.
func (d *Dispatcher) ProcessCVEBatch(ctx context.Context, cves []model.CVE) error {
	if len(cves) == 0 {
		return nil
	}

	var cveIDs []string
	for _, c := range cves {
		cveIDs = append(cveIDs, c.ID)
	}

	type match struct {
		UserID string `bun:"user_id"`
		CVEID  string `bun:"cve_id"`
	}
	var matches []match

	err := d.db.NewSelect().
		TableExpr("users AS u").
		ColumnExpr("u.id AS user_id, cp.cve_id").
		Join("JOIN subscriptions s ON s.user_id = u.id").
		Join("JOIN subscription_targets st ON st.subscription_id = s.id").
		Join("JOIN cve_products cp ON (st.target_type_id = 2 AND st.target_id = (SELECT vendor_id FROM products WHERE id = cp.product_id)) OR (st.target_type_id = 3 AND st.target_id = cp.product_id)").
		Where("u.notification_frequency = 'immediate' AND cp.cve_id IN (?)", bun.In(cveIDs)).
		Scan(ctx, &matches)
	if err != nil {
		return fmt.Errorf("dispatcher: failed to query matching users: %w", err)
	}

	// Build lookup map for CVEs by ID.
	cveLookup := make(map[string]model.CVE, len(cves))
	for _, c := range cves {
		cveLookup[c.ID] = c
	}

	// Group CVEs by user ID.
	userCVEs := make(map[string][]model.CVE)
	for _, m := range matches {
		if cve, ok := cveLookup[m.CVEID]; ok {
			userCVEs[m.UserID] = append(userCVEs[m.UserID], cve)
		}
	}

	// Send notifications per user.
	for userID, matched := range userCVEs {
		subject := fmt.Sprintf("[SECRA Alert] %d New Vulnerabilities Detected", len(matched))

		body := fmt.Sprintf("Hello,\n\nWe found %d new vulnerabilities affecting your monitored assets:\n\n", len(matched))
		for _, cve := range matched {
			body += fmt.Sprintf("- [%s] %s (Severity: %s)\n", cve.SourceUID, cve.Title, derefStr(cve.Severity))
		}
		body += "\nCheck details at SECRA Dashboard.\n"

		log.Printf("dispatcher: sending %d CVEs to user %s", len(matched), userID)
		d.SendToUser(ctx, userID, subject, body, matched)
	}

	return nil
}

func derefStr(s *string) string {
	if s == nil {
		return "UNKNOWN"
	}
	return *s
}
