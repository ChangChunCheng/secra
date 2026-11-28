package auth

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type principalContextKey struct{}

// Principal represents the authenticated actor (human user, Agent via Scoped API Token, or system)
// propagated through request contexts across gRPC, REST, and MCP transports.
type Principal struct {
	ActorType domain.ActorType
	UserID    uuid.UUID
	Username  string
	OrgRole   domain.OrgRole
	TokenID   *uuid.UUID
	TeamID    *uuid.UUID
	Scopes    []string
}

// SystemPrincipal returns a privileged internal system Principal for background jobs and CLI tasks.
func SystemPrincipal(name string) *Principal {
	if name == "" {
		name = "system"
	}
	return &Principal{
		ActorType: domain.ActorTypeSystem,
		Username:  name,
		OrgRole:   domain.OrgRoleAdmin,
	}
}

// IsAgent reports whether the Principal authenticated with a Scoped API Token.
func (p *Principal) IsAgent() bool {
	return p != nil && p.ActorType == domain.ActorTypeAgent
}

// HasScope reports whether the Principal explicitly holds the named Scoped API Token scope.
func (p *Principal) HasScope(scope string) bool {
	if p == nil || scope == "" {
		return false
	}
	return slices.Contains(p.Scopes, scope)
}

// IsAdmin reports whether the Principal has administrative authority.
// For Agents, this requires the explicit "admin" token scope regardless of owner OrgRole.
func (p *Principal) IsAdmin() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeAdmin)
	}
	return p.OrgRole == domain.OrgRoleAdmin
}

// IsAnalystOrAdmin reports whether the Principal has Analyst or Admin authority.
// For Agents, only tokens carrying the "admin" scope satisfy this check.
func (p *Principal) IsAnalystOrAdmin() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeAdmin)
	}
	return p.OrgRole == domain.OrgRoleAdmin || p.OrgRole == domain.OrgRoleAnalyst
}

// CanPublishAdvisory reports whether Advisories submitted by this Principal publish immediately
// rather than entering the Review Queue (see docs/architecture.md Section 5).
func (p *Principal) CanPublishAdvisory() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeIngestPublish) || p.HasScope(domain.ScopeAdmin)
	}
	return p.OrgRole == domain.OrgRoleAdmin || p.OrgRole == domain.OrgRoleAnalyst
}

// CanSubmitAdvisory reports whether the Principal may submit an Advisory (published or pending review).
func (p *Principal) CanSubmitAdvisory() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeIngestSubmit) || p.HasScope(domain.ScopeIngestPublish) || p.HasScope(domain.ScopeAdmin)
	}
	return true
}

// CanReadIntel reports whether the Principal may read Vulnerabilities, Advisories, and Dossiers.
func (p *Principal) CanReadIntel() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeIntelRead) || p.HasScope(domain.ScopeAdmin)
	}
	return true
}

// CanWriteTriage reports whether the Principal may update Triage Status and add Triage Notes.
func (p *Principal) CanWriteTriage() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeTriageWrite) || p.HasScope(domain.ScopeAdmin)
	}
	return true
}

// CanReadAssets reports whether the Principal may read Team Assets and Exposures.
func (p *Principal) CanReadAssets() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeAssetsRead) || p.HasScope(domain.ScopeAssetsWrite) || p.HasScope(domain.ScopeAdmin)
	}
	return true
}

// CanWriteAssets reports whether the Principal may create, import, or mutate Team Assets.
func (p *Principal) CanWriteAssets() bool {
	if p == nil {
		return false
	}
	if p.ActorType == domain.ActorTypeAgent {
		return p.HasScope(domain.ScopeAssetsWrite) || p.HasScope(domain.ScopeAdmin)
	}
	return true
}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	if ctx == nil {
		return nil, false
	}
	p, ok := ctx.Value(principalContextKey{}).(*Principal)
	if !ok || p == nil {
		return nil, false
	}
	return p, true
}

// MustPrincipal extracts the authenticated Principal from ctx or returns domain.ErrUnauthorized.
func MustPrincipal(ctx context.Context) (*Principal, error) {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		return nil, domain.ErrUnauthorized
	}
	return p, nil
}
