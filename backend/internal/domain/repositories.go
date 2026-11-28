package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Filter structs for repository List/Search methods.

type UserFilter struct {
	Query           string
	OrgRole         OrgRole
	IncludeDisabled bool
	Page            PageRequest
}

type TeamFilter struct {
	Query  string
	UserID *uuid.UUID // When set, filters to Teams the user belongs to.
	Page   PageRequest
}

type APITokenFilter struct {
	UserID         *uuid.UUID
	TeamID         *uuid.UUID
	IncludeRevoked bool
	Page           PageRequest
}

type AuditLogFilter struct {
	ActorID      *uuid.UUID
	Action       string
	ResourceType string
	ResourceID   string
	Since        *time.Time
	Until        *time.Time
	Page         PageRequest
}

type SourceFilter struct {
	Region   string
	Category string
	Enabled  *bool
	Page     PageRequest
}

type CollectorRunFilter struct {
	SourceID *uuid.UUID
	Status   CollectorRunStatus
	Page     PageRequest
}

type VulnerabilityFilter struct {
	Query           string
	Severities      []Severity
	IsKEV           *bool
	Regions         []string
	SourceSlugs     []string
	Vendor          string
	Product         string
	PublishedAfter  *time.Time
	PublishedBefore *time.Time
	TeamID          *uuid.UUID
	OnlyExposed     bool
	Page            PageRequest
}

type AdvisoryFilter struct {
	Query           string
	Region          string
	SourceSlug      string
	Severity        Severity
	ReviewStatus    ReviewStatus
	HasCVE          *bool
	PublishedAfter  *time.Time
	PublishedBefore *time.Time
	Page            PageRequest
}

type AssetFilter struct {
	TeamID      uuid.UUID
	Query       string
	AssetType   string
	VendorNorm  string
	ProductNorm string
	Page        PageRequest
}

type ExposureFilter struct {
	TeamID          uuid.UUID
	AssetID         *uuid.UUID
	MatchConfidence MatchConfidence
	Severity        Severity
	TriageStatus    TriageStatus
	IsKEV           *bool
	Page            PageRequest
}

type ChannelFilter struct {
	TeamID      uuid.UUID
	ChannelType ChannelType
	Page        PageRequest
}

type AlertRuleFilter struct {
	TeamID  uuid.UUID
	Enabled *bool
	Page    PageRequest
}

type AlertDeliveryFilter struct {
	TeamID      uuid.UUID
	AlertRuleID *uuid.UUID
	ChannelID   *uuid.UUID
	Status      DeliveryStatus
	Page        PageRequest
}

// Repository interfaces implemented by internal/storage.

type UserRepository interface {
	Create(ctx context.Context, user *User) error
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	GetByUsername(ctx context.Context, username string) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	List(ctx context.Context, filter UserFilter) ([]*User, int64, error)
	Update(ctx context.Context, user *User) error
	Delete(ctx context.Context, id uuid.UUID) error
	Count(ctx context.Context) (int64, error)
}

type TeamRepository interface {
	Create(ctx context.Context, team *Team) error
	GetByID(ctx context.Context, id uuid.UUID) (*Team, error)
	GetBySlug(ctx context.Context, slug string) (*Team, error)
	GetByIDOrSlug(ctx context.Context, idOrSlug string) (*Team, error)
	List(ctx context.Context, filter TeamFilter) ([]*Team, int64, error)
	Update(ctx context.Context, team *Team) error
	Delete(ctx context.Context, id uuid.UUID) error

	AddMember(ctx context.Context, membership *TeamMembership) error
	UpdateMemberRole(ctx context.Context, teamID, userID uuid.UUID, role TeamRole) error
	RemoveMember(ctx context.Context, teamID, userID uuid.UUID) error
	GetMembership(ctx context.Context, teamID, userID uuid.UUID) (*TeamMembership, error)
	ListMembers(ctx context.Context, teamID uuid.UUID, page PageRequest) ([]*TeamMemberView, int64, error)
	ListUserTeams(ctx context.Context, userID uuid.UUID) ([]*UserTeamSummary, error)
}

type APITokenRepository interface {
	Create(ctx context.Context, token *APIToken) error
	GetByID(ctx context.Context, id uuid.UUID) (*APIToken, error)
	GetByHash(ctx context.Context, tokenHash string) (*APIToken, error)
	List(ctx context.Context, filter APITokenFilter) ([]*APIToken, int64, error)
	UpdateLastUsed(ctx context.Context, id uuid.UUID, usedAt time.Time) error
	Revoke(ctx context.Context, id uuid.UUID, revokedAt time.Time) (*APIToken, error)
}

type AuditLogRepository interface {
	Create(ctx context.Context, entry *AuditLog) error
	List(ctx context.Context, filter AuditLogFilter) ([]*AuditLog, int64, error)
}

type SourceRepository interface {
	Create(ctx context.Context, source *Source) error
	GetByID(ctx context.Context, id uuid.UUID) (*Source, error)
	GetBySlug(ctx context.Context, slug string) (*Source, error)
	GetByIDOrSlug(ctx context.Context, idOrSlug string) (*Source, error)
	List(ctx context.Context, filter SourceFilter) ([]*Source, int64, error)
	Update(ctx context.Context, source *Source) error
	UpdateCursorAndStatus(ctx context.Context, id uuid.UUID, cursor map[string]any, lastSuccess *time.Time, lastError string) error
	Delete(ctx context.Context, id uuid.UUID) error
}

type CollectorRunRepository interface {
	Create(ctx context.Context, run *CollectorRun) error
	GetByID(ctx context.Context, id uuid.UUID) (*CollectorRun, error)
	Update(ctx context.Context, run *CollectorRun) error
	List(ctx context.Context, filter CollectorRunFilter) ([]*CollectorRun, int64, error)
	GetLatestBySource(ctx context.Context, sourceID uuid.UUID) (*CollectorRun, error)
	GetLatestBySources(ctx context.Context, sourceIDs []uuid.UUID) (map[uuid.UUID]*CollectorRun, error)
}

type VulnerabilityRepository interface {
	Upsert(ctx context.Context, vuln *Vulnerability) error
	EnsureStub(ctx context.Context, cveID string) (*Vulnerability, error)
	GetByID(ctx context.Context, id uuid.UUID) (*Vulnerability, error)
	GetByCVEID(ctx context.Context, cveID string) (*Vulnerability, error)
	GetByIDOrCVEID(ctx context.Context, idOrCVE string) (*Vulnerability, error)
	Search(ctx context.Context, filter VulnerabilityFilter) ([]*Vulnerability, int64, error)
	Update(ctx context.Context, vuln *Vulnerability) error
	GetDashboardCounts(ctx context.Context, teamID *uuid.UUID) (*DashboardStats, error)
}

type AdvisoryRepository interface {
	Upsert(ctx context.Context, adv *Advisory) error
	GetByID(ctx context.Context, id uuid.UUID) (*Advisory, error)
	GetBySourceExternalID(ctx context.Context, sourceID uuid.UUID, externalID string) (*Advisory, error)
	List(ctx context.Context, filter AdvisoryFilter) ([]*Advisory, int64, error)
	UpdateReviewStatus(ctx context.Context, id uuid.UUID, status ReviewStatus, reviewedBy uuid.UUID, note string) (*Advisory, error)

	LinkVulnerabilities(ctx context.Context, advisoryID uuid.UUID, vulnerabilityIDs []uuid.UUID) error
	ReplaceVulnerabilityLinks(ctx context.Context, advisoryID uuid.UUID, vulnerabilityIDs []uuid.UUID) error
	ListByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*Advisory, error)
	ListCVEIDsByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]string, error)

	ReplaceAffectedPackages(ctx context.Context, advisoryID uuid.UUID, pkgs []*AffectedPackage) error
	ListAffectedPackagesByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]*AffectedPackage, error)
	ListAffectedPackagesByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*AffectedPackage, error)

	ReplaceReferences(ctx context.Context, advisoryID uuid.UUID, refs []*AdvisoryReference) error
	ListReferencesByAdvisoryID(ctx context.Context, advisoryID uuid.UUID) ([]*AdvisoryReference, error)
	ListReferencesByVulnerabilityID(ctx context.Context, vulnerabilityID uuid.UUID) ([]*AdvisoryReference, error)
}

type AssetRepository interface {
	Create(ctx context.Context, asset *Asset) error
	UpsertBatch(ctx context.Context, teamID uuid.UUID, assets []*Asset) (created int, updated int, err error)
	GetByID(ctx context.Context, teamID, id uuid.UUID) (*Asset, error)
	List(ctx context.Context, filter AssetFilter) ([]*Asset, int64, error)
	ListAllByTeam(ctx context.Context, teamID uuid.UUID) ([]*Asset, error)
	ListAll(ctx context.Context) ([]*Asset, error)
	Update(ctx context.Context, asset *Asset) error
	Delete(ctx context.Context, teamID, id uuid.UUID) error
	DeleteAllByTeam(ctx context.Context, teamID uuid.UUID) error
}

type ExposureRepository interface {
	Upsert(ctx context.Context, exposure *Exposure) error
	List(ctx context.Context, filter ExposureFilter) ([]*ExposureView, int64, error)
	ListByVulnerabilityAndTeam(ctx context.Context, teamID, vulnerabilityID uuid.UUID) ([]*ExposureView, error)
	DeleteByAsset(ctx context.Context, assetID uuid.UUID) error
	DeleteStaleForAsset(ctx context.Context, assetID uuid.UUID, evaluatedBefore time.Time) error
	DeletePreCVEByAdvisory(ctx context.Context, advisoryID uuid.UUID) error
}

type TriageRepository interface {
	UpsertRecord(ctx context.Context, record *TriageRecord) (*TriageRecord, error)
	GetByVulnerability(ctx context.Context, teamID, vulnerabilityID uuid.UUID) (*TriageRecord, error)
	GetByAdvisory(ctx context.Context, teamID, advisoryID uuid.UUID) (*TriageRecord, error)
	AddNote(ctx context.Context, note *TriageNote) error
	ListNotes(ctx context.Context, triageRecordID uuid.UUID, page PageRequest) ([]*TriageNote, int64, error)
}

type AlertRepository interface {
	CreateChannel(ctx context.Context, channel *NotificationChannel) error
	GetChannelByID(ctx context.Context, teamID, id uuid.UUID) (*NotificationChannel, error)
	ListChannels(ctx context.Context, filter ChannelFilter) ([]*NotificationChannel, int64, error)
	ListChannelsByIDs(ctx context.Context, ids []uuid.UUID) ([]*NotificationChannel, error)
	UpdateChannel(ctx context.Context, channel *NotificationChannel) error
	DeleteChannel(ctx context.Context, teamID, id uuid.UUID) error

	CreateRule(ctx context.Context, rule *AlertRule) error
	GetRuleByID(ctx context.Context, teamID, id uuid.UUID) (*AlertRule, error)
	ListRules(ctx context.Context, filter AlertRuleFilter) ([]*AlertRule, int64, error)
	ListEnabledRules(ctx context.Context, mode DeliveryMode) ([]*AlertRule, error)
	UpdateRule(ctx context.Context, rule *AlertRule) error
	DeleteRule(ctx context.Context, teamID, id uuid.UUID) error

	CreateDelivery(ctx context.Context, delivery *AlertDelivery) (created bool, err error)
	UpdateDeliveryStatus(ctx context.Context, id uuid.UUID, status DeliveryStatus, attemptCount int, lastError string, sentAt *time.Time) error
	ListDeliveries(ctx context.Context, filter AlertDeliveryFilter) ([]*AlertDeliveryView, int64, error)
}
