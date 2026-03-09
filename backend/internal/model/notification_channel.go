package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type NotificationChannel struct {
	bun.BaseModel `bun:"table:notification_channels"`

	ID         uuid.UUID       `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	UserID     uuid.UUID       `bun:"user_id,notnull,type:uuid" json:"user_id"`
	ProviderID uuid.UUID       `bun:"provider_id,notnull,type:uuid" json:"provider_id"`
	Enabled    bool            `bun:"enabled,notnull,default:true" json:"enabled"`
	Config     json.RawMessage `bun:"config,type:jsonb,notnull,default:'{}'" json:"config"`
	CreatedAt  time.Time       `bun:"created_at,nullzero,notnull,default:now()" json:"created_at"`
	UpdatedAt  time.Time       `bun:"updated_at,nullzero,notnull,default:now()" json:"updated_at"`

	Provider *NotificationProvider `bun:"rel:belongs-to,join:provider_id=id" json:"provider,omitempty"`
}
