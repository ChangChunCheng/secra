package auth

import (
	"context"
	"maps"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// AuditLogger writes attributed immutable audit records to audit_logs for mutating operations.
type AuditLogger struct {
	repo domain.AuditLogRepository
}

// NewAuditLogger creates an AuditLogger backed by AuditLogRepository.
func NewAuditLogger(repo domain.AuditLogRepository) *AuditLogger {
	return &AuditLogger{repo: repo}
}

// Record persists an audit log entry attributed to the Principal in ctx (or ActorTypeSystem if none).
func (l *AuditLogger) Record(ctx context.Context, action, resourceType, resourceID string, metadata map[string]any) error {
	if l == nil || l.repo == nil {
		return nil
	}

	entry := &domain.AuditLog{
		ActorType:    domain.ActorTypeSystem,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Metadata:     cloneMetadata(metadata),
	}

	if p, ok := PrincipalFromContext(ctx); ok {
		entry.ActorType = p.ActorType
		if p.UserID != uuid.Nil {
			uid := p.UserID
			entry.ActorID = &uid
		}
		if p.TokenID != nil && *p.TokenID != uuid.Nil {
			tid := *p.TokenID
			entry.TokenID = &tid
		}
	}

	return l.repo.Create(ctx, entry)
}

func cloneMetadata(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}
