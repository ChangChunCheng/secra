package grpctransport

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

// AuthHandler implements secrav2.AuthServiceServer backed by service.AuthService.
type AuthHandler struct {
	secrav2.UnimplementedAuthServiceServer
	authSvc *service.AuthService
}

// NewAuthHandler creates a gRPC AuthService handler.
func NewAuthHandler(authSvc *service.AuthService) *AuthHandler {
	return &AuthHandler{authSvc: authSvc}
}

func (h *AuthHandler) Login(ctx context.Context, req *secrav2.LoginRequest) (*secrav2.LoginResponse, error) {
	res, err := h.authSvc.Login(ctx, req.GetUsername(), req.GetPassword())
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.LoginResponse{
		AccessToken: res.AccessToken,
		ExpiresAt:   timestamppb.New(res.ExpiresAt),
		User:        UserToProto(res.User),
	}, nil
}

func (h *AuthHandler) GetMe(ctx context.Context, _ *secrav2.GetMeRequest) (*secrav2.GetMeResponse, error) {
	user, teams, err := h.authSvc.GetMe(ctx)
	if err != nil {
		return nil, MapDomainError(err)
	}
	pbTeams := make([]*secrav2.UserTeamSummary, 0, len(teams))
	for _, t := range teams {
		pbTeams = append(pbTeams, UserTeamSummaryToProto(t))
	}
	return &secrav2.GetMeResponse{
		User:  UserToProto(user),
		Teams: pbTeams,
	}, nil
}

func (h *AuthHandler) CreateUser(ctx context.Context, req *secrav2.CreateUserRequest) (*secrav2.CreateUserResponse, error) {
	role, err := OrgRoleFromProto(req.GetOrgRole())
	if err != nil {
		return nil, MapDomainError(err)
	}
	user, err := h.authSvc.CreateUser(ctx, service.CreateUserInput{
		Username: req.GetUsername(),
		Email:    req.GetEmail(),
		Password: req.GetPassword(),
		OrgRole:  role,
		Locale:   req.GetLocale(),
		Timezone: req.GetTimezone(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateUserResponse{
		User: UserToProto(user),
	}, nil
}

func (h *AuthHandler) ListUsers(ctx context.Context, req *secrav2.ListUsersRequest) (*secrav2.ListUsersResponse, error) {
	role, err := OrgRoleFromProto(req.GetOrgRole())
	if err != nil {
		return nil, MapDomainError(err)
	}
	users, page, err := h.authSvc.ListUsers(ctx, domain.UserFilter{
		Query:           req.GetQuery(),
		OrgRole:         role,
		IncludeDisabled: req.GetIncludeDisabled(),
		Page:            PageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	pbUsers := make([]*secrav2.User, 0, len(users))
	for _, u := range users {
		pbUsers = append(pbUsers, UserToProto(u))
	}
	return &secrav2.ListUsersResponse{
		Users: pbUsers,
		Page:  PageResponseToProto(page),
	}, nil
}

func (h *AuthHandler) UpdateUser(ctx context.Context, req *secrav2.UpdateUserRequest) (*secrav2.UpdateUserResponse, error) {
	id, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	input := service.UpdateUserInput{
		ID:       id,
		Email:    req.Email,
		Password: req.Password,
		Locale:   req.Locale,
		Timezone: req.Timezone,
		Disabled: req.Disabled,
	}
	if req.OrgRole != nil {
		role, err := OrgRoleFromProto(*req.OrgRole)
		if err != nil {
			return nil, MapDomainError(err)
		}
		if role == "" {
			return nil, MapDomainError(domain.ErrInvalidInput)
		}
		input.OrgRole = &role
	}

	user, err := h.authSvc.UpdateUser(ctx, input)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateUserResponse{
		User: UserToProto(user),
	}, nil
}

func (h *AuthHandler) DeleteUser(ctx context.Context, req *secrav2.DeleteUserRequest) (*secrav2.DeleteUserResponse, error) {
	id, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	if err := h.authSvc.DeleteUser(ctx, id); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteUserResponse{Deleted: true}, nil
}

func (h *AuthHandler) CreateAPIToken(ctx context.Context, req *secrav2.CreateAPITokenRequest) (*secrav2.CreateAPITokenResponse, error) {
	teamID, err := parseOptionalUUID(req.GetTeamId(), "team_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	var expiresAt *time.Time
	if req.GetExpiresAt() != nil {
		t := req.GetExpiresAt().AsTime().UTC()
		expiresAt = &t
	}

	res, err := h.authSvc.CreateAPIToken(ctx, service.CreateAPITokenInput{
		Name:      req.GetName(),
		TeamID:    teamID,
		Scopes:    req.GetScopes(),
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateAPITokenResponse{
		Token:    res.PlaintextToken,
		ApiToken: APITokenToProto(res.Token),
	}, nil
}

func (h *AuthHandler) ListAPITokens(ctx context.Context, req *secrav2.ListAPITokensRequest) (*secrav2.ListAPITokensResponse, error) {
	userID, err := parseOptionalUUID(req.GetUserId(), "user_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	teamID, err := parseOptionalUUID(req.GetTeamId(), "team_id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	tokens, page, err := h.authSvc.ListAPITokens(ctx, domain.APITokenFilter{
		UserID:         userID,
		TeamID:         teamID,
		IncludeRevoked: req.GetIncludeRevoked(),
		Page:           PageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	pbTokens := make([]*secrav2.APIToken, 0, len(tokens))
	for _, t := range tokens {
		pbTokens = append(pbTokens, APITokenToProto(t))
	}
	return &secrav2.ListAPITokensResponse{
		ApiTokens: pbTokens,
		Page:      PageResponseToProto(page),
	}, nil
}

func (h *AuthHandler) RevokeAPIToken(ctx context.Context, req *secrav2.RevokeAPITokenRequest) (*secrav2.RevokeAPITokenResponse, error) {
	id, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	token, err := h.authSvc.RevokeAPIToken(ctx, id)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.RevokeAPITokenResponse{
		ApiToken: APITokenToProto(token),
	}, nil
}

func (h *AuthHandler) ListAuditLogs(ctx context.Context, req *secrav2.ListAuditLogsRequest) (*secrav2.ListAuditLogsResponse, error) {
	actorID, err := parseOptionalUUID(req.GetActorId(), "actor_id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	var since, until *time.Time
	if req.GetSince() != nil {
		t := req.GetSince().AsTime().UTC()
		since = &t
	}
	if req.GetUntil() != nil {
		t := req.GetUntil().AsTime().UTC()
		until = &t
	}

	logs, page, err := h.authSvc.ListAuditLogs(ctx, domain.AuditLogFilter{
		ActorID:      actorID,
		Action:       req.GetAction(),
		ResourceType: req.GetResourceType(),
		ResourceID:   req.GetResourceId(),
		Since:        since,
		Until:        until,
		Page:         PageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbLogs := make([]*secrav2.AuditLog, 0, len(logs))
	for _, l := range logs {
		pbLogs = append(pbLogs, AuditLogToProto(l))
	}
	return &secrav2.ListAuditLogsResponse{
		AuditLogs: pbLogs,
		Page:      PageResponseToProto(page),
	}, nil
}
