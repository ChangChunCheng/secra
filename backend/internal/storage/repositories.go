package storage

import (
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// Repositories aggregates all PostgreSQL repository implementations for service wiring.
type Repositories struct {
	Users           domain.UserRepository
	Teams           domain.TeamRepository
	APITokens       domain.APITokenRepository
	AuditLogs       domain.AuditLogRepository
	Sources         domain.SourceRepository
	CollectorRuns   domain.CollectorRunRepository
	Vulnerabilities domain.VulnerabilityRepository
	Advisories      domain.AdvisoryRepository
	Assets          domain.AssetRepository
	Exposures       domain.ExposureRepository
	Triage          domain.TriageRepository
	Alerts          domain.AlertRepository
}

// NewRepositories initializes all PostgreSQL/Bun repositories backed by db.
func NewRepositories(db *bun.DB) *Repositories {
	return &Repositories{
		Users:           NewUserRepository(db),
		Teams:           NewTeamRepository(db),
		APITokens:       NewAPITokenRepository(db),
		AuditLogs:       NewAuditLogRepository(db),
		Sources:         NewSourceRepository(db),
		CollectorRuns:   NewCollectorRunRepository(db),
		Vulnerabilities: NewVulnerabilityRepository(db),
		Advisories:      NewAdvisoryRepository(db),
		Assets:          NewAssetRepository(db),
		Exposures:       NewExposureRepository(db),
		Triage:          NewTriageRepository(db),
		Alerts:          NewAlertRepository(db),
	}
}
