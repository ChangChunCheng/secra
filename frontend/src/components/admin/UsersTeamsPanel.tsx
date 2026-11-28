'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  UserCheck,
  UserMinus,
  UserPlus,
  Users,
  X,
  XCircle,
} from 'lucide-react';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { User } from '@/lib/gen/v2/auth';
import { OrgRole, TeamRole, type PageResponse } from '@/lib/gen/v2/common';
import type { Team, TeamMember } from '@/lib/gen/v2/team';
import { useAppSelector } from '@/lib/store';

const ORG_ROLE_OPTIONS: readonly OrgRole[] = [
  OrgRole.ORG_ROLE_ADMIN,
  OrgRole.ORG_ROLE_ANALYST,
  OrgRole.ORG_ROLE_MEMBER,
];

const TEAM_ROLE_OPTIONS: readonly TeamRole[] = [
  TeamRole.TEAM_ROLE_LEAD,
  TeamRole.TEAM_ROLE_MEMBER,
];

const LOCALE_OPTIONS = ['zh-TW', 'en', 'ja'] as const;

const ORG_ROLE_STYLES: Record<OrgRole, string> = {
  [OrgRole.ORG_ROLE_ADMIN]: 'border-rose-500/45 bg-rose-500/15 text-rose-200',
  [OrgRole.ORG_ROLE_ANALYST]:
    'border-cyan-500/45 bg-cyan-500/15 text-cyan-200',
  [OrgRole.ORG_ROLE_MEMBER]:
    'border-slate-600 bg-slate-800/80 text-slate-300',
  [OrgRole.ORG_ROLE_UNSPECIFIED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
  [OrgRole.UNRECOGNIZED]: 'border-slate-700 bg-slate-800/60 text-slate-400',
};

function getOrgRoleKey(role?: OrgRole): TranslationKey {
  switch (role) {
    case OrgRole.ORG_ROLE_ADMIN:
      return 'nav.roleAdmin';
    case OrgRole.ORG_ROLE_ANALYST:
      return 'nav.roleAnalyst';
    default:
      return 'nav.roleMember';
  }
}

function getTeamRoleKey(role?: TeamRole): TranslationKey {
  return role === TeamRole.TEAM_ROLE_LEAD ? 'nav.roleLead' : 'nav.roleMember';
}

export function UsersTeamsPanel() {
  const { t } = useI18n();
  const currentUser = useAppSelector((state) => state.auth.user);
  const currentTimezone = useAppSelector((state) => state.ui.timezone);

  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  // --- Users state ---
  const [users, setUsers] = useState<User[]>([]);
  const [usersPageInfo, setUsersPageInfo] = useState<PageResponse | undefined>(
    undefined,
  );
  const [usersLoading, setUsersLoading] = useState(true);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [userQuery, setUserQuery] = useState('');
  const [userRoleFilter, setUserRoleFilter] = useState<OrgRole | ''>('');
  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [usersPage, setUsersPage] = useState(1);

  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [userFormUsername, setUserFormUsername] = useState('');
  const [userFormEmail, setUserFormEmail] = useState('');
  const [userFormPassword, setUserFormPassword] = useState('');
  const [userFormRole, setUserFormRole] = useState<OrgRole>(
    OrgRole.ORG_ROLE_MEMBER,
  );
  const [userFormLocale, setUserFormLocale] = useState('en');
  const [userFormTimezone, setUserFormTimezone] = useState('UTC');
  const [userFormSubmitting, setUserFormSubmitting] = useState(false);
  const [userFormError, setUserFormError] = useState<string | null>(null);
  const [deletingUser, setDeletingUser] = useState<User | null>(null);
  const [userBusyId, setUserBusyId] = useState<string | null>(null);

  // --- Teams state ---
  const [teams, setTeams] = useState<Team[]>([]);
  const [teamsLoading, setTeamsLoading] = useState(true);
  const [teamsError, setTeamsError] = useState<string | null>(null);
  const [selectedTeamId, setSelectedTeamId] = useState<string | null>(null);

  const [teamModalOpen, setTeamModalOpen] = useState(false);
  const [editingTeam, setEditingTeam] = useState<Team | null>(null);
  const [teamFormName, setTeamFormName] = useState('');
  const [teamFormSlug, setTeamFormSlug] = useState('');
  const [teamFormDesc, setTeamFormDesc] = useState('');
  const [teamFormSubmitting, setTeamFormSubmitting] = useState(false);
  const [teamFormError, setTeamFormError] = useState<string | null>(null);
  const [deletingTeam, setDeletingTeam] = useState<Team | null>(null);

  // --- Team Memberships state ---
  const [members, setMembers] = useState<TeamMember[]>([]);
  const [membersLoading, setMembersLoading] = useState(false);
  const [membersError, setMembersError] = useState<string | null>(null);
  const [addMemberUserId, setAddMemberUserId] = useState('');
  const [addMemberRole, setAddMemberRole] = useState<TeamRole>(
    TeamRole.TEAM_ROLE_MEMBER,
  );
  const [addingMember, setAddingMember] = useState(false);
  const [memberBusyId, setMemberBusyId] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    setUsersLoading(true);
    setUsersError(null);
    try {
      const res = await apiClient.auth.listUsers({
        query: userQuery.trim() || undefined,
        orgRole: userRoleFilter || undefined,
        includeDisabled,
        page: { page: usersPage, pageSize: 20 },
      });
      setUsers(res.users ?? []);
      setUsersPageInfo(res.page);
    } catch (err) {
      setUsersError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setUsersLoading(false);
    }
  }, [userQuery, userRoleFilter, includeDisabled, usersPage, t]);

  const loadTeams = useCallback(async () => {
    setTeamsLoading(true);
    setTeamsError(null);
    try {
      const res = await apiClient.teams.list({
        page: { page: 1, pageSize: 100 },
      });
      const list = res.teams ?? [];
      setTeams(list);
      setSelectedTeamId((prev) => {
        if (prev && list.some((item) => item.id === prev)) {
          return prev;
        }
        return list[0]?.id ?? null;
      });
    } catch (err) {
      setTeamsError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setTeamsLoading(false);
    }
  }, [t]);

  const loadMembers = useCallback(
    async (teamId: string) => {
      setMembersLoading(true);
      setMembersError(null);
      try {
        const res = await apiClient.teams.listMembers({
          teamId,
          page: { page: 1, pageSize: 100 },
        });
        setMembers(res.members ?? []);
      } catch (err) {
        setMembersError(
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
        );
      } finally {
        setMembersLoading(false);
      }
    },
    [t],
  );

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  useEffect(() => {
    void loadTeams();
  }, [loadTeams]);

  useEffect(() => {
    if (selectedTeamId) {
      void loadMembers(selectedTeamId);
    } else {
      setMembers([]);
    }
  }, [selectedTeamId, loadMembers]);

  // --- User Modal Handlers ---
  const openCreateUserModal = () => {
    setEditingUser(null);
    setUserFormUsername('');
    setUserFormEmail('');
    setUserFormPassword('');
    setUserFormRole(OrgRole.ORG_ROLE_MEMBER);
    setUserFormLocale('en');
    setUserFormTimezone(currentTimezone || 'UTC');
    setUserFormError(null);
    setUserModalOpen(true);
  };

  const openEditUserModal = (u: User) => {
    setEditingUser(u);
    setUserFormUsername(u.username);
    setUserFormEmail(u.email);
    setUserFormPassword('');
    setUserFormRole(u.orgRole);
    setUserFormLocale(u.locale || 'en');
    setUserFormTimezone(u.timezone || 'UTC');
    setUserFormError(null);
    setUserModalOpen(true);
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setUserFormError(null);

    const trimmedEmail = userFormEmail.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setUserFormError(t('views.admin.userEmailRequired'));
      return;
    }

    setUserFormSubmitting(true);
    try {
      if (editingUser) {
        await apiClient.auth.updateUser({
          id: editingUser.id,
          email: trimmedEmail,
          orgRole: userFormRole,
          locale: userFormLocale,
          timezone: userFormTimezone.trim() || 'UTC',
          password: userFormPassword.trim() || undefined,
        });
        setFeedback({
          type: 'success',
          message: t('views.admin.userUpdated', {
            username: editingUser.username,
          }),
        });
      } else {
        const trimmedUsername = userFormUsername.trim();
        if (!trimmedUsername) {
          setUserFormError(t('views.admin.userUsernameRequired'));
          setUserFormSubmitting(false);
          return;
        }
        if (!userFormPassword.trim()) {
          setUserFormError(t('views.admin.userPasswordRequired'));
          setUserFormSubmitting(false);
          return;
        }
        const res = await apiClient.auth.createUser({
          username: trimmedUsername,
          email: trimmedEmail,
          password: userFormPassword,
          orgRole: userFormRole,
          locale: userFormLocale,
          timezone: userFormTimezone.trim() || 'UTC',
        });
        setFeedback({
          type: 'success',
          message: t('views.admin.userCreated', {
            username: res.user?.username ?? trimmedUsername,
          }),
        });
      }
      setUserModalOpen(false);
      setEditingUser(null);
      await loadUsers();
    } catch (err) {
      setUserFormError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setUserFormSubmitting(false);
    }
  };

  const handleToggleUserDisabled = async (u: User) => {
    setUserBusyId(u.id);
    setFeedback(null);
    try {
      const nextDisabled = !Boolean(u.disabledAt);
      await apiClient.auth.updateUser({
        id: u.id,
        disabled: nextDisabled,
      });
      setFeedback({
        type: 'success',
        message: t('views.admin.userUpdated', { username: u.username }),
      });
      await loadUsers();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setUserBusyId(null);
    }
  };

  const handleConfirmDeleteUser = async () => {
    if (!deletingUser) return;
    setUserBusyId(deletingUser.id);
    setFeedback(null);
    try {
      await apiClient.auth.deleteUser(deletingUser.id);
      const name = deletingUser.username;
      setDeletingUser(null);
      setFeedback({
        type: 'success',
        message: t('views.admin.userDeleted', { username: name }),
      });
      await loadUsers();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setUserBusyId(null);
    }
  };

  // --- Team Modal Handlers ---
  const openCreateTeamModal = () => {
    setEditingTeam(null);
    setTeamFormName('');
    setTeamFormSlug('');
    setTeamFormDesc('');
    setTeamFormError(null);
    setTeamModalOpen(true);
  };

  const openEditTeamModal = (team: Team) => {
    setEditingTeam(team);
    setTeamFormName(team.name);
    setTeamFormSlug(team.slug);
    setTeamFormDesc(team.description || '');
    setTeamFormError(null);
    setTeamModalOpen(true);
  };

  const handleSaveTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    setTeamFormError(null);

    const trimmedName = teamFormName.trim();
    const trimmedSlug = teamFormSlug.trim().toLowerCase();
    if (!trimmedName) {
      setTeamFormError(t('views.admin.teamNameRequired'));
      return;
    }
    if (!trimmedSlug) {
      setTeamFormError(t('views.admin.teamSlugRequired'));
      return;
    }

    setTeamFormSubmitting(true);
    try {
      if (editingTeam) {
        await apiClient.teams.update({
          id: editingTeam.id,
          name: trimmedName,
          slug: trimmedSlug,
          description: teamFormDesc.trim(),
        });
        setFeedback({
          type: 'success',
          message: t('views.admin.teamUpdated', { name: trimmedName }),
        });
      } else {
        const res = await apiClient.teams.create({
          name: trimmedName,
          slug: trimmedSlug,
          description: teamFormDesc.trim(),
        });
        if (res.team?.id) {
          setSelectedTeamId(res.team.id);
        }
        setFeedback({
          type: 'success',
          message: t('views.admin.teamCreated', { name: trimmedName }),
        });
      }
      setTeamModalOpen(false);
      setEditingTeam(null);
      await loadTeams();
    } catch (err) {
      setTeamFormError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setTeamFormSubmitting(false);
    }
  };

  const handleConfirmDeleteTeam = async () => {
    if (!deletingTeam) return;
    setFeedback(null);
    try {
      await apiClient.teams.delete(deletingTeam.id);
      const name = deletingTeam.name;
      setDeletingTeam(null);
      setFeedback({
        type: 'success',
        message: t('views.admin.teamDeleted', { name }),
      });
      await loadTeams();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    }
  };

  // --- Team Member Handlers ---
  const selectedTeam = teams.find((item) => item.id === selectedTeamId) ?? null;
  const availableUsersForTeam = users.filter(
    (u) => !u.disabledAt && !members.some((m) => m.userId === u.id),
  );

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTeamId || !addMemberUserId) return;
    setAddingMember(true);
    setFeedback(null);
    try {
      const res = await apiClient.teams.addMember({
        teamId: selectedTeamId,
        userId: addMemberUserId,
        teamRole: addMemberRole,
      });
      const addedUsername =
        res.member?.username ??
        users.find((u) => u.id === addMemberUserId)?.username ??
        addMemberUserId;
      setAddMemberUserId('');
      setFeedback({
        type: 'success',
        message: t('views.admin.memberAdded', { username: addedUsername }),
      });
      await Promise.all([loadMembers(selectedTeamId), loadTeams()]);
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setAddingMember(false);
    }
  };

  const handleUpdateMemberRole = async (
    member: TeamMember,
    nextRole: TeamRole,
  ) => {
    if (!selectedTeamId) return;
    setMemberBusyId(member.userId);
    setFeedback(null);
    try {
      await apiClient.teams.updateMemberRole({
        teamId: selectedTeamId,
        userId: member.userId,
        teamRole: nextRole,
      });
      setFeedback({
        type: 'success',
        message: t('views.admin.memberRoleUpdated', {
          username: member.username,
          role: t(getTeamRoleKey(nextRole)),
        }),
      });
      await loadMembers(selectedTeamId);
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setMemberBusyId(null);
    }
  };

  const handleRemoveMember = async (member: TeamMember) => {
    if (!selectedTeamId) return;
    setMemberBusyId(member.userId);
    setFeedback(null);
    try {
      await apiClient.teams.removeMember(selectedTeamId, member.userId);
      setFeedback({
        type: 'success',
        message: t('views.admin.memberRemoved', { username: member.username }),
      });
      await Promise.all([loadMembers(selectedTeamId), loadTeams()]);
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setMemberBusyId(null);
    }
  };

  return (
    <div className="space-y-8">
      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/45 bg-emerald-950/30 text-emerald-100'
              : 'border-rose-500/45 bg-rose-950/30 text-rose-100'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.type === 'success' ? (
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-emerald-400"
                aria-hidden="true"
              />
            ) : (
              <XCircle
                className="h-4 w-4 shrink-0 text-rose-400"
                aria-hidden="true"
              />
            )}
            <span>{feedback.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-[11px] opacity-80 hover:opacity-100"
          >
            {t('common.close')}
          </button>
        </div>
      )}

      {/* Section 1: Users Management */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {t('views.admin.usersSectionTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.usersSectionSubtitle')}
            </p>
          </div>
          <button
            type="button"
            onClick={openCreateUserModal}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
          >
            <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('views.admin.createUser')}</span>
          </button>
        </div>

        {/* User Search & Filter Bar */}
        <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3.5">
          <div className="min-w-[200px] flex-1">
            <label
              htmlFor="admin-user-search"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              {t('common.search')}
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="admin-user-search"
                type="search"
                value={userQuery}
                onChange={(e) => {
                  setUserQuery(e.target.value);
                  setUsersPage(1);
                }}
                placeholder={t('views.admin.userSearchPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="admin-user-role-filter"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              {t('views.admin.userRoleFilter')}
            </label>
            <select
              id="admin-user-role-filter"
              value={userRoleFilter}
              onChange={(e) => {
                setUserRoleFilter(e.target.value as OrgRole | '');
                setUsersPage(1);
              }}
              className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">{t('common.all')}</option>
              {ORG_ROLE_OPTIONS.map((role) => (
                <option key={role} value={role}>
                  {t(getOrgRoleKey(role))}
                </option>
              ))}
            </select>
          </div>

          <label className="flex items-center gap-2 pb-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={includeDisabled}
              onChange={(e) => {
                setIncludeDisabled(e.target.checked);
                setUsersPage(1);
              }}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
            />
            <span>{t('views.admin.includeDisabledUsers')}</span>
          </label>

          <button
            type="button"
            onClick={() => void loadUsers()}
            disabled={usersLoading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${usersLoading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{t('common.refresh')}</span>
          </button>
        </div>

        {usersLoading ? (
          <LoadingPanel rows={4} />
        ) : usersError ? (
          <ErrorPanel message={usersError} onRetry={() => void loadUsers()} />
        ) : users.length === 0 ? (
          <EmptyPanel
            title={t('views.admin.emptyUsersTitle')}
            description={t('views.admin.emptyUsersDesc')}
          />
        ) : (
          <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-2.5">
                      {t('views.admin.colUsername')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colOrgRole')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colAuthProvider')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colLocale')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colUserStatus')}
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-right">
                      {t('common.actions')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {users.map((u) => {
                    const isDisabled = Boolean(u.disabledAt);
                    const isSelf = currentUser?.id === u.id;
                    const roleStyle =
                      ORG_ROLE_STYLES[u.orgRole] ??
                      ORG_ROLE_STYLES[OrgRole.ORG_ROLE_MEMBER];

                    return (
                      <tr
                        key={u.id}
                        className="transition-colors hover:bg-slate-800/35"
                      >
                        <td className="px-4 py-3">
                          <div className="font-medium text-slate-100">
                            {u.username}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400">
                            {u.email}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-semibold ${roleStyle}`}
                          >
                            {t(getOrgRoleKey(u.orgRole))}
                          </span>
                        </td>
                        <td className="px-3 py-3">
                          <span className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            {u.authProvider || 'local'}
                          </span>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-slate-300">
                          {u.locale || 'en'}
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-semibold ${
                              isDisabled
                                ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                                : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            }`}
                          >
                            {isDisabled
                              ? t('views.admin.userStatusDisabled')
                              : t('views.admin.userStatusActive')}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => openEditUserModal(u)}
                              aria-label={`${t('common.edit')} ${u.username}`}
                              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-slate-100"
                            >
                              <Pencil className="h-3 w-3" aria-hidden="true" />
                              <span>{t('common.edit')}</span>
                            </button>
                            <button
                              type="button"
                              disabled={userBusyId === u.id || isSelf}
                              onClick={() => void handleToggleUserDisabled(u)}
                              aria-label={`${isDisabled ? t('views.admin.enableUser') : t('views.admin.disableUser')} ${u.username}`}
                              className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-500/20 disabled:opacity-40"
                            >
                              {isDisabled ? (
                                <UserCheck
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                              ) : (
                                <UserMinus
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                              )}
                              <span>
                                {isDisabled
                                  ? t('views.admin.enableUser')
                                  : t('views.admin.disableUser')}
                              </span>
                            </button>
                            <button
                              type="button"
                              disabled={userBusyId === u.id || isSelf}
                              onClick={() => setDeletingUser(u)}
                              aria-label={`${t('common.delete')} ${u.username}`}
                              className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                            >
                              <Trash2 className="h-3 w-3" aria-hidden="true" />
                              <span>{t('common.delete')}</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {usersPageInfo && (
              <Pagination
                page={usersPage}
                pageInfo={usersPageInfo}
                onPageChange={setUsersPage}
                disabled={usersLoading}
              />
            )}
          </div>
        )}
      </section>

      {/* Section 2: Teams & Memberships */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {t('views.admin.teamsSectionTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.teamsSectionSubtitle')}
            </p>
          </div>
          <button
            type="button"
            onClick={openCreateTeamModal}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('views.admin.createTeam')}</span>
          </button>
        </div>

        {teamsLoading ? (
          <LoadingPanel rows={4} />
        ) : teamsError ? (
          <ErrorPanel message={teamsError} onRetry={() => void loadTeams()} />
        ) : teams.length === 0 ? (
          <EmptyPanel
            title={t('views.admin.emptyTeamsTitle')}
            description={t('views.admin.emptyTeamsDesc')}
          />
        ) : (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            {/* Teams List */}
            <div className="space-y-2.5 lg:col-span-5">
              {teams.map((team) => {
                const isSelected = team.id === selectedTeamId;
                return (
                  <div
                    key={team.id}
                    className={`rounded-lg border p-3.5 transition-colors ${
                      isSelected
                        ? 'border-cyan-500/60 bg-cyan-950/20'
                        : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedTeamId(team.id)}
                        className="min-w-0 flex-1 text-left"
                      >
                        <div className="flex items-center gap-2">
                          <Users
                            className="h-3.5 w-3.5 shrink-0 text-cyan-400"
                            aria-hidden="true"
                          />
                          <span className="truncate text-sm font-semibold text-slate-100">
                            {team.name}
                          </span>
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                          {team.slug}
                        </div>
                        {team.description && (
                          <p className="mt-1 line-clamp-2 text-xs text-slate-400">
                            {team.description}
                          </p>
                        )}
                      </button>

                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          onClick={() => openEditTeamModal(team)}
                          aria-label={`${t('common.edit')} ${team.name}`}
                          className="rounded border border-slate-700 bg-slate-950 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                        >
                          <Pencil className="h-3 w-3" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeletingTeam(team)}
                          aria-label={`${t('common.delete')} ${team.name}`}
                          className="rounded border border-rose-500/35 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                        >
                          <Trash2 className="h-3 w-3" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-2 text-[11px] text-slate-400">
                      <div className="flex items-center gap-3">
                        <span>
                          {t('views.admin.teamMembersCount', {
                            count: team.memberCount,
                          })}
                        </span>
                        <span>
                          {t('views.admin.teamAssetsCount', {
                            count: team.assetCount,
                          })}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedTeamId(team.id)}
                        className="font-medium text-cyan-300 hover:text-cyan-200"
                      >
                        {t('views.admin.manageMembers')}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Selected Team Memberships Manager */}
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 lg:col-span-7">
              {!selectedTeam ? (
                <p className="py-8 text-center text-xs text-slate-400">
                  {t('views.admin.selectTeamPrompt')}
                </p>
              ) : (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        {t('views.admin.membersForTeam', {
                          team: selectedTeam.name,
                        })}
                      </h3>
                      <p className="font-mono text-[11px] text-slate-400">
                        {selectedTeam.slug}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void loadMembers(selectedTeam.id)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      <RefreshCw className="h-3 w-3" aria-hidden="true" />
                      <span>{t('common.refresh')}</span>
                    </button>
                  </div>

                  {/* Add Member Form */}
                  <form
                    onSubmit={(e) => void handleAddMember(e)}
                    className="flex flex-wrap items-end gap-2.5 rounded-md border border-slate-800 bg-slate-950/70 p-3"
                  >
                    <div className="min-w-[180px] flex-1">
                      <label
                        htmlFor="team-add-member-user"
                        className="mb-1 block text-[11px] font-medium text-slate-400"
                      >
                        {t('views.admin.addMemberLabel')}
                      </label>
                      <select
                        id="team-add-member-user"
                        value={addMemberUserId}
                        onChange={(e) => setAddMemberUserId(e.target.value)}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                      >
                        <option value="">
                          {t('views.admin.selectUserPlaceholder')}
                        </option>
                        {availableUsersForTeam.map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.username} ({u.email})
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="min-w-[120px]">
                      <label
                        htmlFor="team-add-member-role"
                        className="mb-1 block text-[11px] font-medium text-slate-400"
                      >
                        {t('views.admin.memberRoleLabel')}
                      </label>
                      <select
                        id="team-add-member-role"
                        value={addMemberRole}
                        onChange={(e) =>
                          setAddMemberRole(e.target.value as TeamRole)
                        }
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                      >
                        {TEAM_ROLE_OPTIONS.map((role) => (
                          <option key={role} value={role}>
                            {t(getTeamRoleKey(role))}
                          </option>
                        ))}
                      </select>
                    </div>

                    <button
                      type="submit"
                      disabled={addingMember || !addMemberUserId}
                      className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
                    >
                      <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t('views.admin.addMemberButton')}</span>
                    </button>
                  </form>

                  {/* Members List */}
                  {membersLoading ? (
                    <LoadingPanel rows={3} />
                  ) : membersError ? (
                    <ErrorPanel
                      message={membersError}
                      onRetry={() => void loadMembers(selectedTeam.id)}
                    />
                  ) : members.length === 0 ? (
                    <EmptyPanel
                      title={t('views.admin.emptyMembersTitle')}
                      description={t('views.admin.emptyMembersDesc')}
                    />
                  ) : (
                    <ul className="divide-y divide-slate-800/80">
                      {members.map((member) => (
                        <li
                          key={member.userId}
                          className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-medium text-slate-100">
                              {member.username}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {member.email}
                            </div>
                          </div>

                          <div className="flex items-center gap-2">
                            <select
                              aria-label={`${t('views.admin.memberRoleLabel')} ${member.username}`}
                              value={member.teamRole}
                              disabled={memberBusyId === member.userId}
                              onChange={(e) =>
                                void handleUpdateMemberRole(
                                  member,
                                  e.target.value as TeamRole,
                                )
                              }
                              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-200 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
                            >
                              {TEAM_ROLE_OPTIONS.map((role) => (
                                <option key={role} value={role}>
                                  {t(getTeamRoleKey(role))}
                                </option>
                              ))}
                            </select>
                            <button
                              type="button"
                              disabled={memberBusyId === member.userId}
                              onClick={() => void handleRemoveMember(member)}
                              aria-label={`${t('views.admin.removeMember')} ${member.username}`}
                              className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                            >
                              <Trash2 className="h-3 w-3" aria-hidden="true" />
                              <span>{t('views.admin.removeMember')}</span>
                            </button>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Create / Edit User Modal */}
      {userModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="user-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <h2
                id="user-modal-title"
                className="text-base font-semibold text-slate-100"
              >
                {editingUser
                  ? t('views.admin.editUser')
                  : t('views.admin.createUser')}
              </h2>
              <button
                type="button"
                onClick={() => setUserModalOpen(false)}
                aria-label={t('common.close')}
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form
              onSubmit={(e) => void handleSaveUser(e)}
              className="space-y-4 p-5"
            >
              {userFormError && (
                <div
                  role="alert"
                  className="rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
                >
                  {userFormError}
                </div>
              )}

              <div>
                <label
                  htmlFor="modal-user-username"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.userUsernameLabel')} *
                </label>
                <input
                  id="modal-user-username"
                  type="text"
                  disabled={Boolean(editingUser)}
                  value={userFormUsername}
                  onChange={(e) => setUserFormUsername(e.target.value)}
                  placeholder={t('views.admin.userUsernamePlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                />
              </div>

              <div>
                <label
                  htmlFor="modal-user-email"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.userEmailLabel')} *
                </label>
                <input
                  id="modal-user-email"
                  type="email"
                  value={userFormEmail}
                  onChange={(e) => setUserFormEmail(e.target.value)}
                  placeholder={t('views.admin.userEmailPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="modal-user-password"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {editingUser
                    ? t('views.admin.userPasswordOptionalLabel')
                    : `${t('views.admin.userPasswordLabel')} *`}
                </label>
                <input
                  id="modal-user-password"
                  type="password"
                  value={userFormPassword}
                  onChange={(e) => setUserFormPassword(e.target.value)}
                  placeholder={t('views.admin.userPasswordPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="modal-user-role"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    {t('views.admin.userOrgRoleLabel')}
                  </label>
                  <select
                    id="modal-user-role"
                    value={userFormRole}
                    onChange={(e) =>
                      setUserFormRole(e.target.value as OrgRole)
                    }
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {ORG_ROLE_OPTIONS.map((role) => (
                      <option key={role} value={role}>
                        {t(getOrgRoleKey(role))}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="modal-user-locale"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    {t('views.admin.userLocaleLabel')}
                  </label>
                  <select
                    id="modal-user-locale"
                    value={userFormLocale}
                    onChange={(e) => setUserFormLocale(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {LOCALE_OPTIONS.map((loc) => (
                      <option key={loc} value={loc}>
                        {loc}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label
                  htmlFor="modal-user-timezone"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.userTimezoneLabel')}
                </label>
                <input
                  id="modal-user-timezone"
                  type="text"
                  value={userFormTimezone}
                  onChange={(e) => setUserFormTimezone(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
                <button
                  type="button"
                  disabled={userFormSubmitting}
                  onClick={() => setUserModalOpen(false)}
                  className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  {t('common.cancel')}
                </button>
                <button
                  type="submit"
                  disabled={userFormSubmitting}
                  className="rounded-md border border-emerald-500/50 bg-emerald-500/20 px-4 py-1.5 text-xs font-semibold text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-50"
                >
                  {editingUser ? t('common.save') : t('common.create')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete User Confirm Modal */}
      {deletingUser && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-user-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-user-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.admin.deleteUserTitle')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.admin.deleteUserConfirm', {
                username: deletingUser.username,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeletingUser(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDeleteUser()}
                className="rounded-md border border-rose-500/60 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30"
              >
                {t('common.delete')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Team Modal */}
      {teamModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="team-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <h2
                id="team-modal-title"
                className="text-base font-semibold text-slate-100"
              >
                {editingTeam
                  ? t('views.admin.editTeam')
                  : t('views.admin.createTeam')}
              </h2>
              <button
                type="button"
                onClick={() => setTeamModalOpen(false)}
                aria-label={t('common.close')}
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form
              onSubmit={(e) => void handleSaveTeam(e)}
              className="space-y-4 p-5"
            >
              {teamFormError && (
                <div
                  role="alert"
                  className="rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
                >
                  {teamFormError}
                </div>
              )}

              <div>
                <label
                  htmlFor="modal-team-name"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.teamNameLabel')} *
                </label>
                <input
                  id="modal-team-name"
                  type="text"
                  value={teamFormName}
                  onChange={(e) => setTeamFormName(e.target.value)}
                  placeholder={t('views.admin.teamNamePlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="modal-team-slug"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.teamSlugLabel')} *
                </label>
                <input
                  id="modal-team-slug"
                  type="text"
                  value={teamFormSlug}
                  onChange={(e) => setTeamFormSlug(e.target.value)}
                  placeholder={t('views.admin.teamSlugPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="modal-team-desc"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  {t('views.admin.teamDescLabel')}
                </label>
                <textarea
                  id="modal-team-desc"
                  rows={2}
                  value={teamFormDesc}
                  onChange={(e) => setTeamFormDesc(e.target.value)}
                  placeholder={t('views.admin.teamDescPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
                <button
                  type="button"
                  disabled={teamFormSubmitting}
                  onClick={() => setTeamModalOpen(false)}
                  className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  {t('common.cancel')}
                </button>
                <button
                  type="submit"
                  disabled={teamFormSubmitting}
                  className="rounded-md border border-cyan-500/50 bg-cyan-500/20 px-4 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
                >
                  {editingTeam ? t('common.save') : t('common.create')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Team Confirm Modal */}
      {deletingTeam && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-team-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-team-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.admin.deleteTeamTitle')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.admin.deleteTeamConfirm', {
                name: deletingTeam.name,
                slug: deletingTeam.slug,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeletingTeam(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDeleteTeam()}
                className="rounded-md border border-rose-500/60 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30"
              >
                {t('common.delete')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default UsersTeamsPanel;
