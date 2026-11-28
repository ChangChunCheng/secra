package grpctransport

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// OrgRoleToProto converts a domain.OrgRole to its Protobuf enum representation.
func OrgRoleToProto(role domain.OrgRole) secrav2.OrgRole {
	switch role {
	case domain.OrgRoleAdmin:
		return secrav2.OrgRole_ORG_ROLE_ADMIN
	case domain.OrgRoleAnalyst:
		return secrav2.OrgRole_ORG_ROLE_ANALYST
	case domain.OrgRoleMember:
		return secrav2.OrgRole_ORG_ROLE_MEMBER
	default:
		return secrav2.OrgRole_ORG_ROLE_UNSPECIFIED
	}
}

// OrgRoleFromProto converts a Protobuf OrgRole enum to domain.OrgRole.
// ORG_ROLE_UNSPECIFIED maps to empty string so callers can apply defaults or omit filters.
func OrgRoleFromProto(role secrav2.OrgRole) (domain.OrgRole, error) {
	switch role {
	case secrav2.OrgRole_ORG_ROLE_UNSPECIFIED:
		return "", nil
	case secrav2.OrgRole_ORG_ROLE_ADMIN:
		return domain.OrgRoleAdmin, nil
	case secrav2.OrgRole_ORG_ROLE_ANALYST:
		return domain.OrgRoleAnalyst, nil
	case secrav2.OrgRole_ORG_ROLE_MEMBER:
		return domain.OrgRoleMember, nil
	default:
		return "", fmt.Errorf("%w: unsupported org_role %v", domain.ErrInvalidInput, role)
	}
}

// TeamRoleToProto converts a domain.TeamRole to its Protobuf enum representation.
func TeamRoleToProto(role domain.TeamRole) secrav2.TeamRole {
	switch role {
	case domain.TeamRoleLead:
		return secrav2.TeamRole_TEAM_ROLE_LEAD
	case domain.TeamRoleMember:
		return secrav2.TeamRole_TEAM_ROLE_MEMBER
	default:
		return secrav2.TeamRole_TEAM_ROLE_UNSPECIFIED
	}
}

// TeamRoleFromProto converts a Protobuf TeamRole enum to domain.TeamRole.
func TeamRoleFromProto(role secrav2.TeamRole) (domain.TeamRole, error) {
	switch role {
	case secrav2.TeamRole_TEAM_ROLE_UNSPECIFIED:
		return "", nil
	case secrav2.TeamRole_TEAM_ROLE_LEAD:
		return domain.TeamRoleLead, nil
	case secrav2.TeamRole_TEAM_ROLE_MEMBER:
		return domain.TeamRoleMember, nil
	default:
		return "", fmt.Errorf("%w: unsupported team_role %v", domain.ErrInvalidInput, role)
	}
}

// PageRequestFromProto converts a Protobuf PageRequest into a domain.PageRequest.
func PageRequestFromProto(req *secrav2.PageRequest) domain.PageRequest {
	if req == nil {
		return domain.PageRequest{}
	}
	return domain.PageRequest{
		Page:      int(req.GetPage()),
		PageSize:  int(req.GetPageSize()),
		PageToken: req.GetPageToken(),
	}
}

// PageResponseToProto converts a domain.PageResult into a Protobuf PageResponse.
func PageResponseToProto(res domain.PageResult) *secrav2.PageResponse {
	return &secrav2.PageResponse{
		Page:          int32(res.Page),
		PageSize:      int32(res.PageSize),
		TotalCount:    res.TotalCount,
		TotalPages:    int32(res.TotalPages),
		NextPageToken: res.NextPageToken,
	}
}

// UserToProto converts a domain.User to its Protobuf representation (never exposing PasswordHash).
func UserToProto(u *domain.User) *secrav2.User {
	if u == nil {
		return nil
	}
	return &secrav2.User{
		Id:           u.ID.String(),
		Username:     u.Username,
		Email:        u.Email,
		OrgRole:      OrgRoleToProto(u.OrgRole),
		AuthProvider: u.AuthProvider,
		Locale:       u.Locale,
		Timezone:     u.Timezone,
		DisabledAt:   optionalTimestamp(u.DisabledAt),
		CreatedAt:    timestamppb.New(u.CreatedAt),
		UpdatedAt:    timestamppb.New(u.UpdatedAt),
	}
}

// UserTeamSummaryToProto converts a domain.UserTeamSummary to Protobuf.
func UserTeamSummaryToProto(s *domain.UserTeamSummary) *secrav2.UserTeamSummary {
	if s == nil {
		return nil
	}
	return &secrav2.UserTeamSummary{
		TeamId:   s.TeamID.String(),
		TeamSlug: s.TeamSlug,
		TeamName: s.TeamName,
		TeamRole: TeamRoleToProto(s.TeamRole),
	}
}

// APITokenToProto converts a domain.APIToken to Protobuf (never exposing TokenHash).
func APITokenToProto(t *domain.APIToken) *secrav2.APIToken {
	if t == nil {
		return nil
	}
	out := &secrav2.APIToken{
		Id:          t.ID.String(),
		UserId:      t.UserID.String(),
		Name:        t.Name,
		TokenPrefix: t.TokenPrefix,
		Scopes:      append([]string(nil), t.Scopes...),
		ExpiresAt:   optionalTimestamp(t.ExpiresAt),
		LastUsedAt:  optionalTimestamp(t.LastUsedAt),
		RevokedAt:   optionalTimestamp(t.RevokedAt),
		CreatedAt:   timestamppb.New(t.CreatedAt),
	}
	if t.TeamID != nil {
		out.TeamId = t.TeamID.String()
	}
	return out
}

// AuditLogToProto converts a domain.AuditLog to Protobuf.
func AuditLogToProto(l *domain.AuditLog) *secrav2.AuditLog {
	if l == nil {
		return nil
	}
	out := &secrav2.AuditLog{
		Id:           l.ID.String(),
		ActorType:    string(l.ActorType),
		ActorName:    l.ActorName,
		Action:       l.Action,
		ResourceType: l.ResourceType,
		ResourceId:   l.ResourceID,
		CreatedAt:    timestamppb.New(l.CreatedAt),
	}
	if l.ActorID != nil {
		out.ActorId = l.ActorID.String()
	}
	if l.TokenID != nil {
		out.TokenId = l.TokenID.String()
	}
	if len(l.Metadata) > 0 {
		if st, err := structpb.NewStruct(normalizeStructMap(l.Metadata)); err == nil {
			out.Metadata = st
		}
	}
	return out
}

// TeamToProto converts a domain.Team to Protobuf.
func TeamToProto(t *domain.Team) *secrav2.Team {
	if t == nil {
		return nil
	}
	return &secrav2.Team{
		Id:          t.ID.String(),
		Slug:        t.Slug,
		Name:        t.Name,
		Description: t.Description,
		MemberCount: int32(t.MemberCount),
		AssetCount:  int32(t.AssetCount),
		CreatedAt:   timestamppb.New(t.CreatedAt),
		UpdatedAt:   timestamppb.New(t.UpdatedAt),
	}
}

// TeamMemberToProto converts a domain.TeamMemberView to Protobuf.
func TeamMemberToProto(m *domain.TeamMemberView) *secrav2.TeamMember {
	if m == nil {
		return nil
	}
	return &secrav2.TeamMember{
		TeamId:   m.TeamID.String(),
		UserId:   m.UserID.String(),
		Username: m.Username,
		Email:    m.Email,
		OrgRole:  OrgRoleToProto(m.OrgRole),
		TeamRole: TeamRoleToProto(m.TeamRole),
		JoinedAt: timestamppb.New(m.JoinedAt),
	}
}

func optionalTimestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func parseRequiredUUID(raw, fieldName string) (uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return uuid.Nil, fmt.Errorf("%w: %s is required", domain.ErrInvalidInput, fieldName)
	}
	id, err := uuid.Parse(trimmed)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: invalid %s UUID", domain.ErrInvalidInput, fieldName)
	}
	return id, nil
}

func parseOptionalUUID(raw, fieldName string) (*uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	id, err := uuid.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s UUID", domain.ErrInvalidInput, fieldName)
	}
	return &id, nil
}

// normalizeStructMap ensures Go slices such as []string are converted to []any so structpb.NewStruct succeeds.
func normalizeStructMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = normalizeStructValue(v)
	}
	return out
}

func normalizeStructValue(v any) any {
	switch tv := v.(type) {
	case []string:
		res := make([]any, len(tv))
		for i, s := range tv {
			res[i] = s
		}
		return res
	case map[string]any:
		return normalizeStructMap(tv)
	default:
		return v
	}
}
