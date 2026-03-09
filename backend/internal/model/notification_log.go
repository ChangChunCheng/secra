package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type NotificationLog struct {
	bun.BaseModel `bun:"table:notification_logs"`

	ID          uuid.UUID       `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	ChannelID   uuid.UUID       `bun:"channel_id,notnull,type:uuid" json:"channel_id"`
	Status      string          `bun:"status,notnull,default:'pending'" json:"status"`
	Attempts    int             `bun:"attempts,notnull,default:0" json:"attempts"`
	MaxAttempts int             `bun:"max_attempts,notnull,default:3" json:"max_attempts"`
	Error       string          `bun:"error" json:"error,omitempty"`
	Payload     json.RawMessage `bun:"payload,type:jsonb" json:"payload,omitempty"`
	SentAt      time.Time       `bun:"sent_at,nullzero,notnull,default:now()" json:"sent_at"`
}
