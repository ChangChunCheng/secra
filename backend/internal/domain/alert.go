package domain

import (
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// NotificationChannel represents an outbound alert destination owned by a Team.
type NotificationChannel struct {
	bun.BaseModel `bun:"table:notification_channels,alias:nc"`

	ID              uuid.UUID      `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TeamID          uuid.UUID      `bun:"team_id,type:uuid,notnull" json:"team_id"`
	Name            string         `bun:"name,notnull" json:"name"`
	ChannelType     ChannelType    `bun:"channel_type,notnull" json:"channel_type"`
	ConfigEncrypted map[string]any `bun:"config_encrypted,type:jsonb,notnull" json:"config_encrypted"`
	Enabled         bool           `bun:"enabled,notnull" json:"enabled"`
	CreatedAt       time.Time      `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt       time.Time      `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
}

// AlertRuleConditions captures the JSONB policy conditions governing an AlertRule.
type AlertRuleConditions struct {
	MatchTeamAssets    bool            `json:"match_team_assets,omitempty"`
	MinMatchConfidence MatchConfidence `json:"min_match_confidence,omitempty"`
	MinSeverity        Severity        `json:"min_severity,omitempty"`
	KEVOnly            bool            `json:"kev_only,omitempty"`
	Regions            []string        `json:"regions,omitempty"`
	SourceSlugs        []string        `json:"source_slugs,omitempty"`
	IncludePreCVE      bool            `json:"include_pre_cve,omitempty"`
}

// AlertRule is a Team-owned routing policy for proactive alert dispatch.
type AlertRule struct {
	bun.BaseModel `bun:"table:alert_rules,alias:ar"`

	ID           uuid.UUID           `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	TeamID       uuid.UUID           `bun:"team_id,type:uuid,notnull" json:"team_id"`
	Name         string              `bun:"name,notnull" json:"name"`
	Conditions   AlertRuleConditions `bun:"conditions,type:jsonb,notnull" json:"conditions"`
	ChannelIDs   []uuid.UUID         `bun:"channel_ids,array,notnull" json:"channel_ids"`
	DeliveryMode DeliveryMode        `bun:"delivery_mode,notnull" json:"delivery_mode"`
	DigestCron   string              `bun:"digest_cron,notnull" json:"digest_cron"`
	Timezone     string              `bun:"timezone,notnull" json:"timezone"`
	Enabled      bool                `bun:"enabled,notnull" json:"enabled"`
	CreatedAt    time.Time           `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt    time.Time           `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
}

// AlertDelivery records a deduplicated delivery attempt for an AlertRule and NotificationChannel.
type AlertDelivery struct {
	bun.BaseModel `bun:"table:alert_deliveries,alias:ad"`

	ID             uuid.UUID      `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	AlertRuleID    uuid.UUID      `bun:"alert_rule_id,type:uuid,notnull" json:"alert_rule_id"`
	ChannelID      uuid.UUID      `bun:"channel_id,type:uuid,notnull" json:"channel_id"`
	DedupKey       string         `bun:"dedup_key,notnull" json:"dedup_key"`
	Status         DeliveryStatus `bun:"status,notnull" json:"status"`
	AttemptCount   int            `bun:"attempt_count,notnull" json:"attempt_count"`
	LastError      string         `bun:"last_error,notnull" json:"last_error"`
	PayloadSummary string         `bun:"payload_summary,notnull" json:"payload_summary"`
	SentAt         *time.Time     `bun:"sent_at" json:"sent_at,omitempty"`
	CreatedAt      time.Time      `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
}

// AlertDeliveryView enriches an AlertDelivery with AlertRule and NotificationChannel metadata.
type AlertDeliveryView struct {
	ID             uuid.UUID      `bun:"id" json:"id"`
	AlertRuleID    uuid.UUID      `bun:"alert_rule_id" json:"alert_rule_id"`
	AlertRuleName  string         `bun:"alert_rule_name" json:"alert_rule_name"`
	ChannelID      uuid.UUID      `bun:"channel_id" json:"channel_id"`
	ChannelName    string         `bun:"channel_name" json:"channel_name"`
	ChannelType    ChannelType    `bun:"channel_type" json:"channel_type"`
	DedupKey       string         `bun:"dedup_key" json:"dedup_key"`
	Status         DeliveryStatus `bun:"status" json:"status"`
	AttemptCount   int            `bun:"attempt_count" json:"attempt_count"`
	LastError      string         `bun:"last_error" json:"last_error"`
	PayloadSummary string         `bun:"payload_summary" json:"payload_summary"`
	SentAt         *time.Time     `bun:"sent_at" json:"sent_at,omitempty"`
	CreatedAt      time.Time      `bun:"created_at" json:"created_at"`
}
