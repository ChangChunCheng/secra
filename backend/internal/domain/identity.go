package domain

import (
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// User represents a local or externally-authenticated account in the SECRA organization.
type User struct {
	bun.BaseModel `bun:"table:users,alias:u"`

	ID              uuid.UUID  `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	Username        string     `bun:"username,notnull" json:"username"`
	Email           string     `bun:"email,notnull" json:"email"`
	PasswordHash    string     `bun:"password_hash,notnull" json:"-"`
	OrgRole         OrgRole    `bun:"org_role,notnull" json:"org_role"`
	AuthProvider    string     `bun:"auth_provider,notnull" json:"auth_provider"`
	ExternalSubject *string    `bun:"external_subject" json:"external_subject,omitempty"`
	Locale          string     `bun:"locale,notnull" json:"locale"`
	Timezone        string     `bun:"timezone,notnull" json:"timezone"`
	DisabledAt      *time.Time `bun:"disabled_at" json:"disabled_at,omitempty"`
	CreatedAt       time.Time  `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt       time.Time  `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`
}

// Team represents an organizational unit owning Assets, Alert Rules, and Notification Channels.
type Team struct {
	bun.BaseModel `bun:"table:teams,alias:t"`

	ID          uuid.UUID `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	Slug        string    `bun:"slug,notnull" json:"slug"`
	Name        string    `bun:"name,notnull" json:"name"`
	Description string    `bun:"description,notnull" json:"description"`
	CreatedAt   time.Time `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
	UpdatedAt   time.Time `bun:"updated_at,notnull,default:current_timestamp" json:"updated_at"`

	// Aggregated read-only counts populated by TeamRepository list/get queries.
	MemberCount int `bun:"member_count,scanonly" json:"member_count"`
	AssetCount  int `bun:"asset_count,scanonly" json:"asset_count"`
}

// TeamMembership links a User to a Team with a TeamRole.
type TeamMembership struct {
	bun.BaseModel `bun:"table:team_memberships,alias:tm"`

	TeamID    uuid.UUID `bun:"team_id,pk,type:uuid" json:"team_id"`
	UserID    uuid.UUID `bun:"user_id,pk,type:uuid" json:"user_id"`
	TeamRole  TeamRole  `bun:"team_role,notnull" json:"team_role"`
	CreatedAt time.Time `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
}

// TeamMemberView enriches a TeamMembership with User identity details.
type TeamMemberView struct {
	TeamID   uuid.UUID `bun:"team_id" json:"team_id"`
	UserID   uuid.UUID `bun:"user_id" json:"user_id"`
	Username string    `bun:"username" json:"username"`
	Email    string    `bun:"email" json:"email"`
	OrgRole  OrgRole   `bun:"org_role" json:"org_role"`
	TeamRole TeamRole  `bun:"team_role" json:"team_role"`
	JoinedAt time.Time `bun:"joined_at" json:"joined_at"`
}

// UserTeamSummary summarizes a Team membership for the authenticated user profile.
type UserTeamSummary struct {
	TeamID   uuid.UUID `bun:"team_id" json:"team_id"`
	TeamSlug string    `bun:"team_slug" json:"team_slug"`
	TeamName string    `bun:"team_name" json:"team_name"`
	TeamRole TeamRole  `bun:"team_role" json:"team_role"`
}

// APIToken represents a Scoped API Token authenticating an Agent or external integration.
type APIToken struct {
	bun.BaseModel `bun:"table:api_tokens,alias:at"`

	ID          uuid.UUID  `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	UserID      uuid.UUID  `bun:"user_id,type:uuid,notnull" json:"user_id"`
	TeamID      *uuid.UUID `bun:"team_id,type:uuid" json:"team_id,omitempty"`
	Name        string     `bun:"name,notnull" json:"name"`
	TokenPrefix string     `bun:"token_prefix,notnull" json:"token_prefix"`
	TokenHash   string     `bun:"token_hash,notnull" json:"-"`
	Scopes      []string   `bun:"scopes,array,notnull" json:"scopes"`
	ExpiresAt   *time.Time `bun:"expires_at" json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `bun:"last_used_at" json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `bun:"revoked_at" json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`
}

// AuditLog records an immutable audit event for user, Agent, or system operations.
type AuditLog struct {
	bun.BaseModel `bun:"table:audit_logs,alias:al"`

	ID           uuid.UUID      `bun:"id,pk,type:uuid,default:gen_random_uuid()" json:"id"`
	ActorType    ActorType      `bun:"actor_type,notnull" json:"actor_type"`
	ActorID      *uuid.UUID     `bun:"actor_id,type:uuid" json:"actor_id,omitempty"`
	TokenID      *uuid.UUID     `bun:"token_id,type:uuid" json:"token_id,omitempty"`
	Action       string         `bun:"action,notnull" json:"action"`
	ResourceType string         `bun:"resource_type,notnull" json:"resource_type"`
	ResourceID   string         `bun:"resource_id,notnull" json:"resource_id"`
	Metadata     map[string]any `bun:"metadata,type:jsonb,notnull" json:"metadata"`
	CreatedAt    time.Time      `bun:"created_at,notnull,default:current_timestamp" json:"created_at"`

	// Optional joined display field.
	ActorName string `bun:"actor_name,scanonly" json:"actor_name,omitempty"`
}
