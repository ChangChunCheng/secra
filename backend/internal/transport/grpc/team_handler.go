package grpctransport

import (
	"context"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/service"
)

// TeamHandler implements secrav2.TeamServiceServer backed by service.TeamService.
type TeamHandler struct {
	secrav2.UnimplementedTeamServiceServer
	teamSvc *service.TeamService
}

// NewTeamHandler creates a gRPC TeamService handler.
func NewTeamHandler(teamSvc *service.TeamService) *TeamHandler {
	return &TeamHandler{teamSvc: teamSvc}
}

func (h *TeamHandler) CreateTeam(ctx context.Context, req *secrav2.CreateTeamRequest) (*secrav2.CreateTeamResponse, error) {
	team, err := h.teamSvc.CreateTeam(ctx, service.CreateTeamInput{
		Slug:        req.GetSlug(),
		Name:        req.GetName(),
		Description: req.GetDescription(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateTeamResponse{
		Team: TeamToProto(team),
	}, nil
}

func (h *TeamHandler) GetTeam(ctx context.Context, req *secrav2.GetTeamRequest) (*secrav2.GetTeamResponse, error) {
	team, err := h.teamSvc.GetTeam(ctx, req.GetId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.GetTeamResponse{
		Team: TeamToProto(team),
	}, nil
}

func (h *TeamHandler) ListTeams(ctx context.Context, req *secrav2.ListTeamsRequest) (*secrav2.ListTeamsResponse, error) {
	teams, page, err := h.teamSvc.ListTeams(ctx, req.GetQuery(), req.GetOnlyMine(), PageRequestFromProto(req.GetPage()))
	if err != nil {
		return nil, MapDomainError(err)
	}
	pbTeams := make([]*secrav2.Team, 0, len(teams))
	for _, t := range teams {
		pbTeams = append(pbTeams, TeamToProto(t))
	}
	return &secrav2.ListTeamsResponse{
		Teams: pbTeams,
		Page:  PageResponseToProto(page),
	}, nil
}

func (h *TeamHandler) UpdateTeam(ctx context.Context, req *secrav2.UpdateTeamRequest) (*secrav2.UpdateTeamResponse, error) {
	team, err := h.teamSvc.UpdateTeam(ctx, service.UpdateTeamInput{
		IDOrSlug:    req.GetId(),
		Slug:        req.Slug,
		Name:        req.Name,
		Description: req.Description,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateTeamResponse{
		Team: TeamToProto(team),
	}, nil
}

func (h *TeamHandler) DeleteTeam(ctx context.Context, req *secrav2.DeleteTeamRequest) (*secrav2.DeleteTeamResponse, error) {
	if err := h.teamSvc.DeleteTeam(ctx, req.GetId()); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteTeamResponse{Deleted: true}, nil
}

func (h *TeamHandler) ListTeamMembers(ctx context.Context, req *secrav2.ListTeamMembersRequest) (*secrav2.ListTeamMembersResponse, error) {
	members, page, err := h.teamSvc.ListTeamMembers(ctx, req.GetTeamId(), PageRequestFromProto(req.GetPage()))
	if err != nil {
		return nil, MapDomainError(err)
	}
	pbMembers := make([]*secrav2.TeamMember, 0, len(members))
	for _, m := range members {
		pbMembers = append(pbMembers, TeamMemberToProto(m))
	}
	return &secrav2.ListTeamMembersResponse{
		Members: pbMembers,
		Page:    PageResponseToProto(page),
	}, nil
}

func (h *TeamHandler) AddTeamMember(ctx context.Context, req *secrav2.AddTeamMemberRequest) (*secrav2.AddTeamMemberResponse, error) {
	userID, err := parseRequiredUUID(req.GetUserId(), "user_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	role, err := TeamRoleFromProto(req.GetTeamRole())
	if err != nil {
		return nil, MapDomainError(err)
	}

	member, err := h.teamSvc.AddTeamMember(ctx, req.GetTeamId(), userID, role)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.AddTeamMemberResponse{
		Member: TeamMemberToProto(member),
	}, nil
}

func (h *TeamHandler) UpdateTeamMemberRole(ctx context.Context, req *secrav2.UpdateTeamMemberRoleRequest) (*secrav2.UpdateTeamMemberRoleResponse, error) {
	userID, err := parseRequiredUUID(req.GetUserId(), "user_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	role, err := TeamRoleFromProto(req.GetTeamRole())
	if err != nil {
		return nil, MapDomainError(err)
	}

	member, err := h.teamSvc.UpdateTeamMemberRole(ctx, req.GetTeamId(), userID, role)
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateTeamMemberRoleResponse{
		Member: TeamMemberToProto(member),
	}, nil
}

func (h *TeamHandler) RemoveTeamMember(ctx context.Context, req *secrav2.RemoveTeamMemberRequest) (*secrav2.RemoveTeamMemberResponse, error) {
	userID, err := parseRequiredUUID(req.GetUserId(), "user_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	if err := h.teamSvc.RemoveTeamMember(ctx, req.GetTeamId(), userID); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.RemoveTeamMemberResponse{Removed: true}, nil
}
