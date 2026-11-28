import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminView } from '@/components/admin';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import type { APIToken, AuditLog, User } from '@/lib/gen/v2/auth';
import {
  CollectorRunStatus,
  OrgRole,
  TeamRole,
  TrustTier,
} from '@/lib/gen/v2/common';
import type { CollectorRun, Source } from '@/lib/gen/v2/source';
import type { Team, TeamMember } from '@/lib/gen/v2/team';
import { setSession } from '@/lib/slices/auth';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

function makeAdminStore() {
  const store = makeStore();
  store.dispatch(
    setSession({
      token: 'jwt-admin-token',
      user: {
        id: 'user-admin',
        username: 'admin',
        email: 'admin@secra.local',
        orgRole: OrgRole.ORG_ROLE_ADMIN,
        authProvider: 'local',
        locale: 'en',
        timezone: 'Asia/Taipei',
        disabledAt: undefined,
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
    }),
  );
  store.dispatch(setTimezone('Asia/Taipei'));
  return store;
}

function makeMockSources(): Source[] {
  return [
    {
      id: 'src-nvd',
      slug: 'nvd',
      name: 'NVD API v2',
      category: 'national',
      region: 'US',
      protocol: 'nvd',
      trustTier: TrustTier.TRUST_TIER_OFFICIAL,
      priorityRank: 20,
      config: { schedule_cron: '0 0 * * * *' },
      enabled: true,
      builtIn: true,
      cursorState: undefined,
      lastSuccessAt: '2026-04-12T08:00:00Z',
      lastError: '',
      lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-04-12T08:00:00Z',
    },
    {
      id: 'src-twcert',
      slug: 'twcert',
      name: 'TWCERT/CC',
      category: 'national',
      region: 'TW',
      protocol: 'rss',
      trustTier: TrustTier.TRUST_TIER_OFFICIAL,
      priorityRank: 30,
      config: { schedule_cron: '0 */30 * * * *' },
      enabled: true,
      builtIn: true,
      cursorState: undefined,
      lastSuccessAt: '2026-04-12T07:30:00Z',
      lastError: 'upstream timeout 504',
      lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED,
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-04-12T07:30:00Z',
    },
    {
      id: 'src-custom-csaf',
      slug: 'paloalto-csaf',
      name: 'Palo Alto CSAF',
      category: 'vendor',
      region: 'VENDOR',
      protocol: 'csaf_2_0',
      trustTier: TrustTier.TRUST_TIER_TRUSTED,
      priorityRank: 15,
      config: {
        feed_url: 'https://security.paloaltonetworks.com/csaf/provider-metadata.json',
        schedule_cron: '0 */30 * * * *',
      },
      enabled: true,
      builtIn: false,
      cursorState: undefined,
      lastSuccessAt: undefined,
      lastError: '',
      lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED,
      createdAt: '2026-04-10T00:00:00Z',
      updatedAt: '2026-04-10T00:00:00Z',
    },
  ];
}

function makeMockRuns(): CollectorRun[] {
  return [
    {
      id: 'run-1',
      sourceId: 'src-nvd',
      sourceSlug: 'nvd',
      status: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
      startedAt: '2026-04-12T08:00:00Z',
      finishedAt: '2026-04-12T08:00:04Z',
      itemsFetched: 45,
      itemsUpserted: 12,
      errorMessage: '',
      isBackfill: false,
    },
    {
      id: 'run-2',
      sourceId: 'src-twcert',
      sourceSlug: 'twcert',
      status: CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED,
      startedAt: '2026-04-12T07:30:00Z',
      finishedAt: '2026-04-12T07:30:15Z',
      itemsFetched: 0,
      itemsUpserted: 0,
      errorMessage: 'upstream timeout 504',
      isBackfill: false,
    },
  ];
}

function makeMockUsers(): User[] {
  return [
    {
      id: 'user-admin',
      username: 'admin',
      email: 'admin@secra.local',
      orgRole: OrgRole.ORG_ROLE_ADMIN,
      authProvider: 'local',
      locale: 'en',
      timezone: 'Asia/Taipei',
      disabledAt: undefined,
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'user-analyst',
      username: 'alice',
      email: 'alice@secra.local',
      orgRole: OrgRole.ORG_ROLE_ANALYST,
      authProvider: 'local',
      locale: 'zh-TW',
      timezone: 'Asia/Taipei',
      disabledAt: undefined,
      createdAt: '2026-02-01T00:00:00Z',
      updatedAt: '2026-02-01T00:00:00Z',
    },
    {
      id: 'user-member',
      username: 'kenji',
      email: 'kenji@secra.local',
      orgRole: OrgRole.ORG_ROLE_MEMBER,
      authProvider: 'local',
      locale: 'ja',
      timezone: 'Asia/Tokyo',
      disabledAt: undefined,
      createdAt: '2026-03-01T00:00:00Z',
      updatedAt: '2026-03-01T00:00:00Z',
    },
  ];
}

function makeMockTeams(): Team[] {
  return [
    {
      id: 'team-soc',
      slug: 'soc-defense',
      name: 'SOC Defense',
      description: 'Core security operations and incident triage',
      memberCount: 2,
      assetCount: 48,
      createdAt: '2026-01-15T00:00:00Z',
      updatedAt: '2026-04-01T00:00:00Z',
    },
  ];
}

function makeMockMembers(): TeamMember[] {
  return [
    {
      teamId: 'team-soc',
      userId: 'user-analyst',
      username: 'alice',
      email: 'alice@secra.local',
      orgRole: OrgRole.ORG_ROLE_ANALYST,
      teamRole: TeamRole.TEAM_ROLE_LEAD,
      joinedAt: '2026-02-01T00:00:00Z',
    },
  ];
}

function makeMockTokens(): APIToken[] {
  return [
    {
      id: 'tok-1',
      userId: 'user-admin',
      teamId: 'team-soc',
      name: 'Claude SOC Reader',
      tokenPrefix: 'secra_a1b2',
      scopes: ['intel:read', 'assets:read'],
      expiresAt: '2026-07-01T00:00:00Z',
      lastUsedAt: '2026-04-12T06:00:00Z',
      revokedAt: undefined,
      createdAt: '2026-04-01T00:00:00Z',
    },
    {
      id: 'tok-2',
      userId: 'user-admin',
      teamId: '',
      name: 'Legacy CI Bot',
      tokenPrefix: 'secra_old9',
      scopes: ['intel:read'],
      expiresAt: undefined,
      lastUsedAt: undefined,
      revokedAt: '2026-04-05T00:00:00Z',
      createdAt: '2026-03-01T00:00:00Z',
    },
  ];
}

function makeMockAuditLogs(): AuditLog[] {
  return [
    {
      id: 'audit-1',
      actorType: 'agent',
      actorId: 'tok-1',
      actorName: 'Claude SOC Reader',
      tokenId: 'tok-1',
      action: 'mcp.tool.get_cve_dossier',
      resourceType: 'vulnerability',
      resourceId: 'CVE-2026-9999',
      metadata: { cve_id: 'CVE-2026-9999', team_id: 'team-soc' },
      createdAt: '2026-04-12T09:10:00Z',
    },
    {
      id: 'audit-2',
      actorType: 'user',
      actorId: 'user-admin',
      actorName: 'admin',
      tokenId: '',
      action: 'api_token.create',
      resourceType: 'api_token',
      resourceId: 'tok-1',
      metadata: { scopes: ['intel:read', 'assets:read'] },
      createdAt: '2026-04-12T08:00:00Z',
    },
  ];
}

describe('AdminView (View 6) — Collectors, RBAC, Scoped API Tokens/MCP, Audit Logs', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('lists Collectors, toggles enabled, triggers a manual run, filters Run Logs, and creates a custom CSAF/RSS Source', async () => {
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: makeMockSources(),
      page: undefined,
    });
    const listAllRunsSpy = vi
      .spyOn(apiClient.sources, 'listAllRuns')
      .mockResolvedValue({
        runs: makeMockRuns(),
        page: undefined,
      });
    const listRunsSpy = vi
      .spyOn(apiClient.sources, 'listRuns')
      .mockResolvedValue({
        runs: [makeMockRuns()[0]],
        page: undefined,
      });
    const updateSpy = vi
      .spyOn(apiClient.sources, 'update')
      .mockResolvedValue({
        source: { ...makeMockSources()[0], enabled: false },
      });
    const triggerSpy = vi
      .spyOn(apiClient.sources, 'trigger')
      .mockResolvedValue({
        run: {
          id: 'run-new',
          sourceId: 'src-nvd',
          sourceSlug: 'nvd',
          status: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
          startedAt: '2026-04-12T10:00:00Z',
          finishedAt: '2026-04-12T10:00:02Z',
          itemsFetched: 24,
          itemsUpserted: 7,
          errorMessage: '',
          isBackfill: false,
        },
      });
    const createSpy = vi
      .spyOn(apiClient.sources, 'create')
      .mockResolvedValue({
        source: {
          id: 'src-redhat',
          slug: 'redhat-csaf',
          name: 'Red Hat CSAF',
          category: 'vendor',
          region: 'VENDOR',
          protocol: 'csaf_2_0',
          trustTier: TrustTier.TRUST_TIER_TRUSTED,
          priorityRank: 12,
          config: {
            feed_url: 'https://access.redhat.com/security/data/csaf/v2/advisories/provider-metadata.json',
            schedule_cron: '0 */30 * * * *',
          },
          enabled: true,
          builtIn: false,
          cursorState: undefined,
          lastSuccessAt: undefined,
          lastError: '',
          lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED,
          createdAt: '2026-04-12T10:05:00Z',
          updatedAt: '2026-04-12T10:05:00Z',
        },
      });

    render(
      <Provider store={makeAdminStore()}>
        <I18nProvider initialLocale="en">
          <AdminView initialTab="collectors" />
        </I18nProvider>
      </Provider>,
    );

    expect(await screen.findByText('NVD API v2')).toBeInTheDocument();
    expect(screen.getByText('TWCERT/CC')).toBeInTheDocument();
    expect(screen.getByText('Palo Alto CSAF')).toBeInTheDocument();
    expect(listAllRunsSpy).toHaveBeenCalledTimes(1);

    // Toggle NVD enabled state
    fireEvent.click(screen.getByRole('switch', { name: /NVD API v2/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        id: 'src-nvd',
        enabled: false,
      });
    });

    // Trigger manual Collector run
    fireEvent.click(screen.getByRole('button', { name: 'Trigger Now nvd' }));
    await waitFor(() => {
      expect(triggerSpy).toHaveBeenCalledWith({
        id: 'src-nvd',
        isBackfill: false,
      });
    });
    expect(
      await screen.findByText(/Triggered Collector "nvd".*24 fetched, 7 upserted/i),
    ).toBeInTheDocument();

    // Filter Run Logs by specific Source (calls apiClient.sources.listRuns)
    fireEvent.change(screen.getByLabelText('Filter by Source'), {
      target: { value: 'src-nvd' },
    });
    await waitFor(() => {
      expect(listRunsSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          sourceId: 'src-nvd',
        }),
      );
    });

    // Open Add Custom Source modal & submit CSAF 2.0 feed
    fireEvent.click(screen.getByRole('button', { name: 'Add Custom Source' }));
    const dialog = await screen.findByRole('dialog');

    fireEvent.change(within(dialog).getByLabelText(/Source Slug/i), {
      target: { value: 'redhat-csaf' },
    });
    fireEvent.change(within(dialog).getByLabelText(/Display Name/i), {
      target: { value: 'Red Hat CSAF' },
    });
    fireEvent.change(within(dialog).getByLabelText(/Priority Rank/i), {
      target: { value: '12' },
    });
    fireEvent.change(
      within(dialog).getByLabelText(/Feed \/ Provider Metadata URL/i),
      {
        target: {
          value:
            'https://access.redhat.com/security/data/csaf/v2/advisories/provider-metadata.json',
        },
      },
    );
    fireEvent.change(within(dialog).getByLabelText(/Auth Header Name/i), {
      target: { value: 'Authorization' },
    });
    fireEvent.change(within(dialog).getByLabelText(/Auth Token/i), {
      target: { value: 'Bearer secret-csaf-token' },
    });

    fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith({
        slug: 'redhat-csaf',
        name: 'Red Hat CSAF',
        category: 'vendor',
        region: 'VENDOR',
        protocol: 'csaf_2_0',
        trustTier: TrustTier.TRUST_TIER_TRUSTED,
        priorityRank: 12,
        config: {
          feed_url:
            'https://access.redhat.com/security/data/csaf/v2/advisories/provider-metadata.json',
          schedule_cron: '0 */30 * * * *',
          auth_header: 'Authorization',
          auth_token: 'Bearer secret-csaf-token',
        },
        enabled: true,
      });
    });
  });

  it('manages Users & Teams RBAC (Create User, Disable User, Create Team, Add & Update Team Member)', async () => {
    vi.spyOn(apiClient.auth, 'listUsers').mockResolvedValue({
      users: makeMockUsers(),
      page: undefined,
    });
    const createUserSpy = vi
      .spyOn(apiClient.auth, 'createUser')
      .mockResolvedValue({
        user: {
          id: 'user-new',
          username: 'bob',
          email: 'bob@secra.local',
          orgRole: OrgRole.ORG_ROLE_ANALYST,
          authProvider: 'local',
          locale: 'en',
          timezone: 'Asia/Taipei',
          disabledAt: undefined,
          createdAt: '2026-04-12T10:00:00Z',
          updatedAt: '2026-04-12T10:00:00Z',
        },
      });
    const updateUserSpy = vi
      .spyOn(apiClient.auth, 'updateUser')
      .mockResolvedValue({
        user: { ...makeMockUsers()[2], disabledAt: '2026-04-12T10:01:00Z' },
      });

    vi.spyOn(apiClient.teams, 'list').mockResolvedValue({
      teams: makeMockTeams(),
      page: undefined,
    });
    vi.spyOn(apiClient.teams, 'listMembers').mockResolvedValue({
      members: makeMockMembers(),
      page: undefined,
    });
    const createTeamSpy = vi
      .spyOn(apiClient.teams, 'create')
      .mockResolvedValue({
        team: {
          id: 'team-cloud',
          slug: 'cloud-sec',
          name: 'Cloud Security',
          description: 'Cloud assets',
          memberCount: 0,
          assetCount: 0,
          createdAt: '2026-04-12T10:02:00Z',
          updatedAt: '2026-04-12T10:02:00Z',
        },
      });
    const addMemberSpy = vi
      .spyOn(apiClient.teams, 'addMember')
      .mockResolvedValue({
        member: {
          teamId: 'team-soc',
          userId: 'user-member',
          username: 'kenji',
          email: 'kenji@secra.local',
          orgRole: OrgRole.ORG_ROLE_MEMBER,
          teamRole: TeamRole.TEAM_ROLE_LEAD,
          joinedAt: '2026-04-12T10:03:00Z',
        },
      });
    const updateRoleSpy = vi
      .spyOn(apiClient.teams, 'updateMemberRole')
      .mockResolvedValue({
        member: {
          ...makeMockMembers()[0],
          teamRole: TeamRole.TEAM_ROLE_MEMBER,
        },
      });

    render(
      <Provider store={makeAdminStore()}>
        <I18nProvider initialLocale="en">
          <AdminView initialTab="usersTeams" />
        </I18nProvider>
      </Provider>,
    );

    expect(await screen.findByText('alice@secra.local')).toBeInTheDocument();
    expect(await screen.findByText('SOC Defense')).toBeInTheDocument();

    // Create User
    fireEvent.click(screen.getByRole('button', { name: 'Create User' }));
    const userDialog = await screen.findByRole('dialog');
    fireEvent.change(within(userDialog).getByLabelText(/Username/i), {
      target: { value: 'bob' },
    });
    fireEvent.change(within(userDialog).getByLabelText(/Email/i), {
      target: { value: 'bob@secra.local' },
    });
    fireEvent.change(within(userDialog).getByLabelText(/Password/i), {
      target: { value: 'SuperSecret123!' },
    });
    fireEvent.change(within(userDialog).getByLabelText(/Organization Role/i), {
      target: { value: OrgRole.ORG_ROLE_ANALYST },
    });
    fireEvent.click(within(userDialog).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createUserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'bob',
          email: 'bob@secra.local',
          orgRole: OrgRole.ORG_ROLE_ANALYST,
        }),
      );
    });

    // Disable user kenji
    fireEvent.click(screen.getByRole('button', { name: 'Disable kenji' }));
    await waitFor(() => {
      expect(updateUserSpy).toHaveBeenCalledWith({
        id: 'user-member',
        disabled: true,
      });
    });

    // Add kenji to SOC Defense as Lead
    fireEvent.change(screen.getByLabelText('Add User to Team'), {
      target: { value: 'user-member' },
    });
    fireEvent.change(screen.getByLabelText('Team Role'), {
      target: { value: TeamRole.TEAM_ROLE_LEAD },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add Member' }));

    await waitFor(() => {
      expect(addMemberSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        userId: 'user-member',
        teamRole: TeamRole.TEAM_ROLE_LEAD,
      });
    });

    // Update alice's team role to Member
    fireEvent.change(screen.getByLabelText('Team Role alice'), {
      target: { value: TeamRole.TEAM_ROLE_MEMBER },
    });
    await waitFor(() => {
      expect(updateRoleSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        userId: 'user-analyst',
        teamRole: TeamRole.TEAM_ROLE_MEMBER,
      });
    });

    // Create a new Team
    fireEvent.click(screen.getByRole('button', { name: 'Create Team' }));
    const teamDialog = await screen.findByRole('dialog');
    fireEvent.change(within(teamDialog).getByLabelText(/Team Name/i), {
      target: { value: 'Cloud Security' },
    });
    fireEvent.change(within(teamDialog).getByLabelText(/Team Slug/i), {
      target: { value: 'cloud-sec' },
    });
    fireEvent.click(within(teamDialog).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createTeamSpy).toHaveBeenCalledWith({
        name: 'Cloud Security',
        slug: 'cloud-sec',
        description: '',
      });
    });
  });

  it('creates a Scoped API Token, reveals plaintext once, revokes tokens, and copies both Streamable HTTP & stdio MCP JSON configs', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    vi.spyOn(apiClient.auth, 'listAPITokens').mockResolvedValue({
      apiTokens: makeMockTokens(),
      page: undefined,
    });
    vi.spyOn(apiClient.teams, 'list').mockResolvedValue({
      teams: makeMockTeams(),
      page: undefined,
    });
    const createTokenSpy = vi
      .spyOn(apiClient.auth, 'createAPIToken')
      .mockResolvedValue({
        token: 'secra_live_secret_9876543210',
        apiToken: {
          id: 'tok-new',
          userId: 'user-admin',
          teamId: 'team-soc',
          name: 'Gemini Triage Bot',
          tokenPrefix: 'secra_live',
          scopes: ['intel:read', 'triage:write', 'assets:read'],
          expiresAt: '2026-07-12T00:00:00Z',
          lastUsedAt: undefined,
          revokedAt: undefined,
          createdAt: '2026-04-12T10:00:00Z',
        },
      });
    const revokeTokenSpy = vi
      .spyOn(apiClient.auth, 'revokeAPIToken')
      .mockResolvedValue({
        apiToken: { ...makeMockTokens()[0], revokedAt: '2026-04-12T10:10:00Z' },
      });

    render(
      <Provider store={makeAdminStore()}>
        <I18nProvider initialLocale="en">
          <AdminView initialTab="tokensMcp" />
        </I18nProvider>
      </Provider>,
    );

    expect(await screen.findByText('Claude SOC Reader')).toBeInTheDocument();
    expect(screen.getByText('Legacy CI Bot')).toBeInTheDocument();

    // Verify all 6 Core MCP Tools are listed
    expect(screen.getByText('search_vulnerabilities')).toBeInTheDocument();
    expect(screen.getByText('get_cve_dossier')).toBeInTheDocument();
    expect(screen.getByText('list_advisories')).toBeInTheDocument();
    expect(screen.getByText('check_exposure')).toBeInTheDocument();
    expect(screen.getByText('submit_advisory')).toBeInTheDocument();
    expect(screen.getByText('update_triage_status')).toBeInTheDocument();

    // Select Triage Agent preset and create a Scoped API Token
    fireEvent.click(screen.getByRole('button', { name: 'Triage Agent' }));
    fireEvent.change(screen.getByLabelText(/Token Name/i), {
      target: { value: 'Gemini Triage Bot' },
    });
    fireEvent.change(screen.getByLabelText(/Team Scope Binding/i), {
      target: { value: 'team-soc' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Generate Scoped API Token' }),
    );

    await waitFor(() => {
      expect(createTokenSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Gemini Triage Bot',
          teamId: 'team-soc',
          scopes: ['intel:read', 'triage:write', 'assets:read'],
        }),
      );
    });

    // One-time plaintext token reveal banner appears
    const revealed = await screen.findByTestId('revealed-api-token');
    expect(revealed).toHaveTextContent('secra_live_secret_9876543210');

    // Both MCP JSON configs automatically include the newly created token
    const httpPre = screen.getByTestId('mcp-http-config-json');
    expect(httpPre.textContent).toContain('/mcp');
    expect(httpPre.textContent).toContain(
      'Bearer secra_live_secret_9876543210',
    );

    const stdioPre = screen.getByTestId('mcp-stdio-config-json');
    expect(stdioPre.textContent).toContain('"command": "secra"');
    expect(stdioPre.textContent).toContain('secra_live_secret_9876543210');

    // Copy Streamable HTTP JSON & CLI stdio JSON
    fireEvent.click(screen.getByRole('button', { name: 'Copy HTTP Config' }));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith(
        expect.stringContaining('Bearer secra_live_secret_9876543210'),
      );
    });

    fireEvent.click(screen.getByRole('button', { name: 'Copy stdio Config' }));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith(
        expect.stringContaining('"stdio"'),
      );
    });

    // Revoke active token
    fireEvent.click(
      screen.getByRole('button', { name: 'Revoke Claude SOC Reader' }),
    );
    const revokeDialog = await screen.findByRole('dialog');
    fireEvent.click(
      within(revokeDialog).getByRole('button', { name: 'Revoke' }),
    );

    await waitFor(() => {
      expect(revokeTokenSpy).toHaveBeenCalledWith('tok-1');
    });
  });

  it('loads and filters Audit Logs including Agent mcp.tool.* invocations', async () => {
    const listAuditSpy = vi
      .spyOn(apiClient.auth, 'listAuditLogs')
      .mockResolvedValue({
        auditLogs: makeMockAuditLogs(),
        page: undefined,
      });

    render(
      <Provider store={makeAdminStore()}>
        <I18nProvider initialLocale="en">
          <AdminView initialTab="auditLogs" />
        </I18nProvider>
      </Provider>,
    );

    expect(
      await screen.findByText('mcp.tool.get_cve_dossier'),
    ).toBeInTheDocument();
    expect(screen.getByText('Claude SOC Reader')).toBeInTheDocument();
    expect(screen.getByText('api_token.create')).toBeInTheDocument();

    // Quick MCP Tool Calls filter
    fireEvent.click(screen.getByRole('button', { name: 'MCP Tool Calls' }));
    await waitFor(() => {
      expect(listAuditSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          action: 'mcp.tool.',
        }),
      );
    });

    // Filter by resourceType
    fireEvent.change(screen.getByLabelText('Resource Type'), {
      target: { value: 'vulnerability' },
    });
    await waitFor(() => {
      expect(listAuditSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          resourceType: 'vulnerability',
        }),
      );
    });
  });

  it.each<{ locale: Locale; expectedTitle: string; expectedTab: string }>([
    {
      locale: 'zh-TW',
      expectedTitle: '系統管理與 AI 代理整合',
      expectedTab: 'API 權杖與 MCP',
    },
    {
      locale: 'en',
      expectedTitle: 'Admin & Agent Integrations',
      expectedTab: 'Scoped API Tokens & MCP',
    },
    {
      locale: 'ja',
      expectedTitle: '管理・エージェント連携',
      expectedTab: 'API トークン・MCP',
    },
  ])(
    'renders View 6 cleanly across locale $locale',
    async ({ locale, expectedTitle, expectedTab }) => {
      vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
        sources: [],
        page: undefined,
      });
      vi.spyOn(apiClient.sources, 'listAllRuns').mockResolvedValue({
        runs: [],
        page: undefined,
      });

      render(
        <Provider store={makeAdminStore()}>
          <I18nProvider initialLocale={locale}>
            <AdminView />
          </I18nProvider>
        </Provider>,
      );

      expect(
        await screen.findByRole('heading', { name: expectedTitle }),
      ).toBeInTheDocument();
      expect(
        screen.getByRole('tab', { name: expectedTab }),
      ).toBeInTheDocument();
    },
  );
});
