package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type alertRepo struct {
	db *bun.DB
}

// NewAlertRepository creates a PostgreSQL-backed AlertRepository.
func NewAlertRepository(db *bun.DB) domain.AlertRepository {
	return &alertRepo{db: db}
}

// --- Notification Channels ---

func (r *alertRepo) CreateChannel(ctx context.Context, channel *domain.NotificationChannel) error {
	if channel.ID == uuid.Nil {
		channel.ID = uuid.New()
	}
	channel.ConfigEncrypted = nonNilMap(channel.ConfigEncrypted)
	now := time.Now().UTC()
	if channel.CreatedAt.IsZero() {
		channel.CreatedAt = now
	}
	if channel.UpdatedAt.IsZero() {
		channel.UpdatedAt = now
	}
	_, err := r.db.NewInsert().Model(channel).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *alertRepo) GetChannelByID(ctx context.Context, teamID, id uuid.UUID) (*domain.NotificationChannel, error) {
	ch := new(domain.NotificationChannel)
	err := r.db.NewSelect().Model(ch).
		Where("nc.team_id = ? AND nc.id = ?", teamID, id).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return ch, nil
}

func (r *alertRepo) ListChannels(ctx context.Context, filter domain.ChannelFilter) ([]*domain.NotificationChannel, int64, error) {
	var channels []*domain.NotificationChannel
	q := r.db.NewSelect().Model(&channels).Where("nc.team_id = ?", filter.TeamID)
	if filter.ChannelType != "" {
		q = q.Where("nc.channel_type = ?", filter.ChannelType)
	}

	total, err := q.Order("nc.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return channels, int64(total), nil
}

func (r *alertRepo) ListChannelsByIDs(ctx context.Context, ids []uuid.UUID) ([]*domain.NotificationChannel, error) {
	if len(ids) == 0 {
		return []*domain.NotificationChannel{}, nil
	}
	var channels []*domain.NotificationChannel
	err := r.db.NewSelect().Model(&channels).
		Where("nc.id = ANY(?)", pgdialect.Array(ids)).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return channels, nil
}

func (r *alertRepo) UpdateChannel(ctx context.Context, channel *domain.NotificationChannel) error {
	channel.ConfigEncrypted = nonNilMap(channel.ConfigEncrypted)
	channel.UpdatedAt = time.Now().UTC()
	res, err := r.db.NewUpdate().
		Model(channel).
		Column("name", "channel_type", "config_encrypted", "enabled", "updated_at").
		Where("id = ? AND team_id = ?", channel.ID, channel.TeamID).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *alertRepo) DeleteChannel(ctx context.Context, teamID, id uuid.UUID) error {
	res, err := r.db.NewDelete().
		Model((*domain.NotificationChannel)(nil)).
		Where("team_id = ? AND id = ?", teamID, id).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// --- Alert Rules ---

func (r *alertRepo) CreateRule(ctx context.Context, rule *domain.AlertRule) error {
	if rule.ID == uuid.Nil {
		rule.ID = uuid.New()
	}
	rule.ChannelIDs = nonNilUUIDs(rule.ChannelIDs)
	if rule.DeliveryMode == "" {
		rule.DeliveryMode = domain.DeliveryModeImmediate
	}
	if rule.Timezone == "" {
		rule.Timezone = "UTC"
	}
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	}
	if rule.UpdatedAt.IsZero() {
		rule.UpdatedAt = now
	}
	_, err := r.db.NewInsert().Model(rule).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *alertRepo) GetRuleByID(ctx context.Context, teamID, id uuid.UUID) (*domain.AlertRule, error) {
	rule := new(domain.AlertRule)
	err := r.db.NewSelect().Model(rule).
		Where("ar.team_id = ? AND ar.id = ?", teamID, id).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return rule, nil
}

func (r *alertRepo) ListRules(ctx context.Context, filter domain.AlertRuleFilter) ([]*domain.AlertRule, int64, error) {
	var rules []*domain.AlertRule
	q := r.db.NewSelect().Model(&rules).Where("ar.team_id = ?", filter.TeamID)
	if filter.Enabled != nil {
		q = q.Where("ar.enabled = ?", *filter.Enabled)
	}

	total, err := q.Order("ar.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return rules, int64(total), nil
}

func (r *alertRepo) ListEnabledRules(ctx context.Context, mode domain.DeliveryMode) ([]*domain.AlertRule, error) {
	var rules []*domain.AlertRule
	q := r.db.NewSelect().Model(&rules).Where("ar.enabled = TRUE")
	if mode != "" {
		q = q.Where("ar.delivery_mode = ?", mode)
	}
	err := q.Order("ar.created_at ASC").Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return rules, nil
}

func (r *alertRepo) UpdateRule(ctx context.Context, rule *domain.AlertRule) error {
	rule.ChannelIDs = nonNilUUIDs(rule.ChannelIDs)
	rule.UpdatedAt = time.Now().UTC()
	res, err := r.db.NewUpdate().
		Model(rule).
		Column("name", "conditions", "channel_ids", "delivery_mode", "digest_cron", "timezone", "enabled", "updated_at").
		Where("id = ? AND team_id = ?", rule.ID, rule.TeamID).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *alertRepo) DeleteRule(ctx context.Context, teamID, id uuid.UUID) error {
	res, err := r.db.NewDelete().
		Model((*domain.AlertRule)(nil)).
		Where("team_id = ? AND id = ?", teamID, id).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// --- Alert Deliveries ---

func (r *alertRepo) CreateDelivery(ctx context.Context, delivery *domain.AlertDelivery) (bool, error) {
	if delivery.ID == uuid.Nil {
		delivery.ID = uuid.New()
	}
	if delivery.Status == "" {
		delivery.Status = domain.DeliveryStatusPending
	}
	if delivery.CreatedAt.IsZero() {
		delivery.CreatedAt = time.Now().UTC()
	}

	err := r.db.NewInsert().
		Model(delivery).
		On("CONFLICT (alert_rule_id, channel_id, dedup_key) DO NOTHING").
		Returning("*").
		Scan(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, mapPGError(err)
	}
	return true, nil
}

func (r *alertRepo) UpdateDeliveryStatus(ctx context.Context, id uuid.UUID, status domain.DeliveryStatus, attemptCount int, lastError string, sentAt *time.Time) error {
	res, err := r.db.NewUpdate().
		Model((*domain.AlertDelivery)(nil)).
		Set("status = ?", status).
		Set("attempt_count = ?", attemptCount).
		Set("last_error = ?", lastError).
		Set("sent_at = ?", sentAt).
		Where("id = ?", id).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *alertRepo) ListDeliveries(ctx context.Context, filter domain.AlertDeliveryFilter) ([]*domain.AlertDeliveryView, int64, error) {
	var views []*domain.AlertDeliveryView
	q := r.db.NewSelect().
		TableExpr("alert_deliveries AS ad").
		Join("JOIN alert_rules AS ar ON ar.id = ad.alert_rule_id").
		Join("JOIN notification_channels AS nc ON nc.id = ad.channel_id").
		ColumnExpr("ad.id, ad.alert_rule_id, ar.name AS alert_rule_name").
		ColumnExpr("ad.channel_id, nc.name AS channel_name, nc.channel_type").
		ColumnExpr("ad.dedup_key, ad.status, ad.attempt_count, ad.last_error, ad.payload_summary, ad.sent_at, ad.created_at").
		Where("ar.team_id = ?", filter.TeamID)

	if filter.AlertRuleID != nil {
		q = q.Where("ad.alert_rule_id = ?", *filter.AlertRuleID)
	}
	if filter.ChannelID != nil {
		q = q.Where("ad.channel_id = ?", *filter.ChannelID)
	}
	if filter.Status != "" {
		q = q.Where("ad.status = ?", filter.Status)
	}

	total, err := q.Order("ad.created_at DESC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx, &views)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return views, int64(total), nil
}
