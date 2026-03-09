package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type NotificationProvider struct {
	bun.BaseModel `bun:"table:notification_providers"`

	ID        uuid.UUID       `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	Type      string          `bun:"type,notnull" json:"type"`
	Name      string          `bun:"name,notnull" json:"name"`
	Enabled   bool            `bun:"enabled,notnull,default:false" json:"enabled"`
	Config    json.RawMessage `bun:"config,type:jsonb,notnull,default:'{}'" json:"config"`
	CreatedAt time.Time       `bun:"created_at,nullzero,notnull,default:now()" json:"created_at"`
	UpdatedAt time.Time       `bun:"updated_at,nullzero,notnull,default:now()" json:"updated_at"`
}
