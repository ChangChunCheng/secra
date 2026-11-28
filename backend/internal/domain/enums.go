package domain

// OrgRole defines a user's organization-wide RBAC role.
type OrgRole string

const (
	OrgRoleAdmin   OrgRole = "admin"
	OrgRoleAnalyst OrgRole = "analyst"
	OrgRoleMember  OrgRole = "member"
)

func (r OrgRole) IsValid() bool {
	switch r {
	case OrgRoleAdmin, OrgRoleAnalyst, OrgRoleMember:
		return true
	default:
		return false
	}
}

// TeamRole defines a user's role within a specific Team.
type TeamRole string

const (
	TeamRoleLead   TeamRole = "lead"
	TeamRoleMember TeamRole = "member"
)

func (r TeamRole) IsValid() bool {
	switch r {
	case TeamRoleLead, TeamRoleMember:
		return true
	default:
		return false
	}
}

// ActorType identifies the category of actor in AuditLogs and TriageNotes.
type ActorType string

const (
	ActorTypeUser   ActorType = "user"
	ActorTypeAgent  ActorType = "agent"
	ActorTypeSystem ActorType = "system"
)

func (t ActorType) IsValid() bool {
	switch t {
	case ActorTypeUser, ActorTypeAgent, ActorTypeSystem:
		return true
	default:
		return false
	}
}

// SubmittedByType identifies who submitted an Advisory.
type SubmittedByType string

const (
	SubmittedByCollector SubmittedByType = "collector"
	SubmittedByUser      SubmittedByType = "user"
	SubmittedByAgent     SubmittedByType = "agent"
	SubmittedBySystem    SubmittedByType = "system"
)

func (t SubmittedByType) IsValid() bool {
	switch t {
	case SubmittedByCollector, SubmittedByUser, SubmittedByAgent, SubmittedBySystem:
		return true
	default:
		return false
	}
}

// Severity represents canonical severity levels for Vulnerabilities and Advisories.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
	SeverityUnknown  Severity = "UNKNOWN"
)

func (s Severity) IsValid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo, SeverityUnknown:
		return true
	default:
		return false
	}
}

// Rank returns a numeric severity rank (higher means more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// TrustTier determines whether an Advisory publishes immediately or enters the Review Queue.
type TrustTier string

const (
	TrustTierOfficial       TrustTier = "official"
	TrustTierTrusted        TrustTier = "trusted"
	TrustTierReviewRequired TrustTier = "review_required"
)

func (t TrustTier) IsValid() bool {
	switch t {
	case TrustTierOfficial, TrustTierTrusted, TrustTierReviewRequired:
		return true
	default:
		return false
	}
}

// ReviewStatus tracks publication state of an Advisory.
type ReviewStatus string

const (
	ReviewStatusPublished     ReviewStatus = "published"
	ReviewStatusPendingReview ReviewStatus = "pending_review"
	ReviewStatusRejected      ReviewStatus = "rejected"
)

func (s ReviewStatus) IsValid() bool {
	switch s {
	case ReviewStatusPublished, ReviewStatusPendingReview, ReviewStatusRejected:
		return true
	default:
		return false
	}
}

// VersionScheme identifies the versioning strategy used on an AffectedPackage.
type VersionScheme string

const (
	VersionSchemeSemver  VersionScheme = "semver"
	VersionSchemeVendor  VersionScheme = "vendor"
	VersionSchemeExact   VersionScheme = "exact"
	VersionSchemeUnknown VersionScheme = "unknown"
)

func (s VersionScheme) IsValid() bool {
	switch s {
	case VersionSchemeSemver, VersionSchemeVendor, VersionSchemeExact, VersionSchemeUnknown:
		return true
	default:
		return false
	}
}

// CollectorRunStatus tracks execution outcomes of a Collector run.
type CollectorRunStatus string

const (
	CollectorRunRunning   CollectorRunStatus = "running"
	CollectorRunSucceeded CollectorRunStatus = "succeeded"
	CollectorRunFailed    CollectorRunStatus = "failed"
	CollectorRunPartial   CollectorRunStatus = "partial"
)

func (s CollectorRunStatus) IsValid() bool {
	switch s {
	case CollectorRunRunning, CollectorRunSucceeded, CollectorRunFailed, CollectorRunPartial:
		return true
	default:
		return false
	}
}

// MatchConfidence indicates the certainty of an Asset Exposure match.
type MatchConfidence string

const (
	MatchConfidenceConfirmedAffected MatchConfidence = "confirmed_affected"
	MatchConfidencePotential         MatchConfidence = "potential"
)

func (c MatchConfidence) IsValid() bool {
	switch c {
	case MatchConfidenceConfirmedAffected, MatchConfidencePotential:
		return true
	default:
		return false
	}
}

// TriageStatus tracks a Team's handling state for a Vulnerability or Pre-CVE Advisory.
type TriageStatus string

const (
	TriageStatusNew           TriageStatus = "new"
	TriageStatusInvestigating TriageStatus = "investigating"
	TriageStatusMitigated     TriageStatus = "mitigated"
	TriageStatusIgnored       TriageStatus = "ignored"
)

func (s TriageStatus) IsValid() bool {
	switch s {
	case TriageStatusNew, TriageStatusInvestigating, TriageStatusMitigated, TriageStatusIgnored:
		return true
	default:
		return false
	}
}

// ChannelType identifies outbound Notification Channel destinations.
type ChannelType string

const (
	ChannelTypeEmail   ChannelType = "email"
	ChannelTypeSlack   ChannelType = "slack"
	ChannelTypeTeams   ChannelType = "teams"
	ChannelTypeDiscord ChannelType = "discord"
	ChannelTypeWebhook ChannelType = "webhook"
)

func (t ChannelType) IsValid() bool {
	switch t {
	case ChannelTypeEmail, ChannelTypeSlack, ChannelTypeTeams, ChannelTypeDiscord, ChannelTypeWebhook:
		return true
	default:
		return false
	}
}

// DeliveryMode controls whether an Alert Rule fires immediately or on a digest schedule.
type DeliveryMode string

const (
	DeliveryModeImmediate DeliveryMode = "immediate"
	DeliveryModeDigest    DeliveryMode = "digest"
)

func (m DeliveryMode) IsValid() bool {
	switch m {
	case DeliveryModeImmediate, DeliveryModeDigest:
		return true
	default:
		return false
	}
}

// DeliveryStatus tracks the dispatch status of an AlertDelivery record.
type DeliveryStatus string

const (
	DeliveryStatusPending DeliveryStatus = "pending"
	DeliveryStatusSent    DeliveryStatus = "sent"
	DeliveryStatusFailed  DeliveryStatus = "failed"
	DeliveryStatusSkipped DeliveryStatus = "skipped"
)

func (s DeliveryStatus) IsValid() bool {
	switch s {
	case DeliveryStatusPending, DeliveryStatusSent, DeliveryStatusFailed, DeliveryStatusSkipped:
		return true
	default:
		return false
	}
}

// Canonical Scoped API Token permission scopes.
const (
	ScopeIntelRead     = "intel:read"
	ScopeTriageWrite   = "triage:write"
	ScopeIngestSubmit  = "ingest:submit"
	ScopeIngestPublish = "ingest:publish"
	ScopeAssetsRead    = "assets:read"
	ScopeAssetsWrite   = "assets:write"
	ScopeAdmin         = "admin"
)
