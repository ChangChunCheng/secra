package service_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

func TestTeamServiceIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, cleanup := startTestDB(t)
	defer cleanup()

	boot, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "admin-pass-123", "admin@secra.local")
	require.NoError(t, err)

	hash, err := auth.HashPassword("password123")
	require.NoError(t, err)

	analyst := &domain.User{
		Username: "soc-analyst", Email: "soc@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleAnalyst,
	}
	require.NoError(t, repos.Users.Create(ctx, analyst))

	memberA := &domain.User{
		Username: "dev-a", Email: "deva@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember,
	}
	require.NoError(t, repos.Users.Create(ctx, memberA))

	memberB := &domain.User{
		Username: "dev-b", Email: "devb@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember,
	}
	require.NoError(t, repos.Users.Create(ctx, memberB))

	teamSvc := service.NewTeamService(repos.Teams, repos.Users, repos.AuditLogs)

	adminCtx := userCtx(ctx, boot.Admin)
	analystCtx := userCtx(ctx, analyst)
	memberACtx := userCtx(ctx, memberA)
	memberBCtx := userCtx(ctx, memberB)

	// 1. CreateTeam: member forbidden, invalid slug rejected, analyst succeeds and becomes lead.
	_, err = teamSvc.CreateTeam(memberACtx, service.CreateTeamInput{Slug: "platform", Name: "Platform"})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = teamSvc.CreateTeam(analystCtx, service.CreateTeamInput{Slug: "Bad Slug!", Name: "Bad"})
	assert.ErrorIs(t, err, domain.ErrInvalidInput)

	secOpsTeam, err := teamSvc.CreateTeam(analystCtx, service.CreateTeamInput{
		Slug:        "secops",
		Name:        "Security Operations",
		Description: "SOC incident response team",
	})
	require.NoError(t, err)
	assert.Equal(t, "secops", secOpsTeam.Slug)
	assert.Equal(t, 1, secOpsTeam.MemberCount)

	// Duplicate slug conflicts.
	_, err = teamSvc.CreateTeam(adminCtx, service.CreateTeamInput{Slug: "secops", Name: "Duplicate"})
	assert.ErrorIs(t, err, domain.ErrConflict)

	// 2. GetTeam by UUID and slug; ListTeams with only_mine.
	fetchedBySlug, err := teamSvc.GetTeam(memberACtx, "secops")
	require.NoError(t, err)
	assert.Equal(t, secOpsTeam.ID, fetchedBySlug.ID)

	allTeams, page, err := teamSvc.ListTeams(memberACtx, "", false, domain.PageRequest{})
	require.NoError(t, err)
	assert.Equal(t, int64(2), page.TotalCount) // default + secops
	assert.Len(t, allTeams, 2)

	myTeams, _, err := teamSvc.ListTeams(analystCtx, "", true, domain.PageRequest{})
	require.NoError(t, err)
	require.Len(t, myTeams, 1)
	assert.Equal(t, "secops", myTeams[0].Slug)

	// 3. AddTeamMember: team lead (analyst) can add memberA as member; regular memberA cannot add memberB.
	addedA, err := teamSvc.AddTeamMember(analystCtx, secOpsTeam.ID.String(), memberA.ID, domain.TeamRoleMember)
	require.NoError(t, err)
	assert.Equal(t, domain.TeamRoleMember, addedA.TeamRole)
	assert.Equal(t, "dev-a", addedA.Username)

	_, err = teamSvc.AddTeamMember(memberACtx, secOpsTeam.ID.String(), memberB.ID, domain.TeamRoleMember)
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Non-member memberB cannot list members of secops; memberA CAN list members.
	_, _, err = teamSvc.ListTeamMembers(memberBCtx, "secops", domain.PageRequest{})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	members, memberPage, err := teamSvc.ListTeamMembers(memberACtx, "secops", domain.PageRequest{})
	require.NoError(t, err)
	assert.Equal(t, int64(2), memberPage.TotalCount)
	assert.Len(t, members, 2)

	// 4. Promote memberA to Team Lead -> now memberA CAN update the team and add/remove memberB!
	promoted, err := teamSvc.UpdateTeamMemberRole(analystCtx, "secops", memberA.ID, domain.TeamRoleLead)
	require.NoError(t, err)
	assert.Equal(t, domain.TeamRoleLead, promoted.TeamRole)

	newDesc := "Updated by team lead"
	updatedTeam, err := teamSvc.UpdateTeam(memberACtx, service.UpdateTeamInput{
		IDOrSlug:    "secops",
		Description: &newDesc,
	})
	require.NoError(t, err)
	assert.Equal(t, "Updated by team lead", updatedTeam.Description)

	_, err = teamSvc.AddTeamMember(memberACtx, "secops", memberB.ID, domain.TeamRoleMember)
	require.NoError(t, err)

	// Regular memberB cannot update team or remove members.
	otherDesc := "Hacked"
	_, err = teamSvc.UpdateTeam(memberBCtx, service.UpdateTeamInput{IDOrSlug: "secops", Description: &otherDesc})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	err = teamSvc.RemoveTeamMember(memberBCtx, "secops", memberA.ID)
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// Team lead memberA removes memberB.
	require.NoError(t, teamSvc.RemoveTeamMember(memberACtx, "secops", memberB.ID))

	// 5. DeleteTeam: admin only (even team lead / analyst cannot delete).
	err = teamSvc.DeleteTeam(analystCtx, "secops")
	assert.ErrorIs(t, err, domain.ErrForbidden)

	err = teamSvc.DeleteTeam(memberACtx, "secops")
	assert.ErrorIs(t, err, domain.ErrForbidden)

	require.NoError(t, teamSvc.DeleteTeam(adminCtx, "secops"))

	_, err = teamSvc.GetTeam(adminCtx, "secops")
	assert.ErrorIs(t, err, domain.ErrNotFound)

	// 6. Verify all team mutations were recorded in audit_logs.
	logs, _, err := repos.AuditLogs.List(ctx, domain.AuditLogFilter{
		ResourceType: "team",
		ResourceID:   secOpsTeam.ID.String(),
		Page:         domain.PageRequest{Page: 1, PageSize: 50},
	})
	require.NoError(t, err)

	actions := make(map[string]int)
	for _, entry := range logs {
		actions[entry.Action]++
	}
	assert.Equal(t, 1, actions["team.create"])
	assert.Equal(t, 2, actions["team.member.add"])
	assert.Equal(t, 1, actions["team.member.update_role"])
	assert.Equal(t, 1, actions["team.update"])
	assert.Equal(t, 1, actions["team.member.remove"])
	assert.Equal(t, 1, actions["team.delete"])
}
