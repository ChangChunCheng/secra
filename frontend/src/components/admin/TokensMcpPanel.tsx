'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  RefreshCw,
  ShieldOff,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { formatTimestamp } from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { APIToken } from '@/lib/gen/v2/auth';
import type { PageResponse } from '@/lib/gen/v2/common';
import type { Team } from '@/lib/gen/v2/team';

export interface TokensMcpPanelProps {
  timezone: string;
}

export const ALL_API_SCOPES: ReadonlyArray<{
  scope: string;
  descKey: TranslationKey;
}> = [
  { scope: 'intel:read', descKey: 'views.admin.scopeIntelReadDesc' },
  { scope: 'triage:write', descKey: 'views.admin.scopeTriageWriteDesc' },
  { scope: 'ingest:submit', descKey: 'views.admin.scopeIngestSubmitDesc' },
  { scope: 'ingest:publish', descKey: 'views.admin.scopeIngestPublishDesc' },
  { scope: 'assets:read', descKey: 'views.admin.scopeAssetsReadDesc' },
  { scope: 'assets:write', descKey: 'views.admin.scopeAssetsWriteDesc' },
  { scope: 'admin', descKey: 'views.admin.scopeAdminDesc' },
];

export const TOKEN_SCOPE_PRESETS: ReadonlyArray<{
  id: string;
  labelKey: TranslationKey;
  scopes: readonly string[];
}> = [
  {
    id: 'read-only',
    labelKey: 'views.admin.presetReadOnly',
    scopes: ['intel:read', 'assets:read'],
  },
  {
    id: 'triage',
    labelKey: 'views.admin.presetTriage',
    scopes: ['intel:read', 'triage:write', 'assets:read'],
  },
  {
    id: 'trusted-ingest',
    labelKey: 'views.admin.presetTrustedIngest',
    scopes: ['intel:read', 'ingest:publish'],
  },
  {
    id: 'full-admin',
    labelKey: 'views.admin.presetFullAdmin',
    scopes: [
      'intel:read',
      'triage:write',
      'ingest:submit',
      'ingest:publish',
      'assets:read',
      'assets:write',
      'admin',
    ],
  },
];

export const CORE_MCP_TOOLS: ReadonlyArray<{
  name: string;
  scopes: string;
  descKey: TranslationKey;
}> = [
  {
    name: 'search_vulnerabilities',
    scopes: 'intel:read',
    descKey: 'views.admin.mcpToolSearchVulnsDesc',
  },
  {
    name: 'get_cve_dossier',
    scopes: 'intel:read',
    descKey: 'views.admin.mcpToolGetDossierDesc',
  },
  {
    name: 'list_advisories',
    scopes: 'intel:read',
    descKey: 'views.admin.mcpToolListAdvisoriesDesc',
  },
  {
    name: 'check_exposure',
    scopes: 'intel:read / assets:read',
    descKey: 'views.admin.mcpToolCheckExposureDesc',
  },
  {
    name: 'submit_advisory',
    scopes: 'ingest:submit | ingest:publish',
    descKey: 'views.admin.mcpToolSubmitAdvisoryDesc',
  },
  {
    name: 'update_triage_status',
    scopes: 'triage:write',
    descKey: 'views.admin.mcpToolUpdateTriageDesc',
  },
];

type ExpirationOption = '30d' | '90d' | '365d' | 'never';

function computeExpiresAt(exp: ExpirationOption): string | undefined {
  const daysMap: Record<Exclude<ExpirationOption, 'never'>, number> = {
    '30d': 30,
    '90d': 90,
    '365d': 365,
  };
  if (exp === 'never') {
    return undefined;
  }
  const ms = Date.now() + daysMap[exp] * 24 * 60 * 60 * 1000;
  return new Date(ms).toISOString();
}

function getDefaultOrigin(): string {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin;
  }
  return 'http://localhost';
}

export function buildStreamableHttpMcpConfig(
  origin: string,
  token: string,
): string {
  const cleanOrigin = (origin.trim() || 'http://localhost').replace(/\/+$/, '');
  const effectiveToken = token.trim() || '<YOUR_SECRA_TOKEN>';
  return JSON.stringify(
    {
      mcpServers: {
        secra: {
          url: `${cleanOrigin}/mcp`,
          headers: {
            Authorization: `Bearer ${effectiveToken}`,
          },
        },
      },
    },
    null,
    2,
  );
}

export function buildStdioMcpConfig(origin: string, token: string): string {
  const cleanOrigin = (origin.trim() || 'http://localhost').replace(/\/+$/, '');
  const effectiveToken = token.trim() || '<YOUR_SECRA_TOKEN>';
  return JSON.stringify(
    {
      mcpServers: {
        secra: {
          command: 'secra',
          args: [
            'mcp',
            'stdio',
            '--url',
            `${cleanOrigin}/mcp`,
            '--token',
            effectiveToken,
          ],
        },
      },
    },
    null,
    2,
  );
}

export function TokensMcpPanel({ timezone }: TokensMcpPanelProps) {
  const { t, locale } = useI18n();

  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [tokensPage, setTokensPage] = useState(1);
  const [includeRevoked, setIncludeRevoked] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [teams, setTeams] = useState<Team[]>([]);

  // Create form state
  const [tokenName, setTokenName] = useState('');
  const [teamId, setTeamId] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'intel:read',
    'assets:read',
  ]);
  const [expiration, setExpiration] = useState<ExpirationOption>('90d');
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // One-time plaintext reveal state
  const [revealedToken, setRevealedToken] = useState<string | null>(null);
  const [copiedTarget, setCopiedTarget] = useState<
    'token' | 'http' | 'stdio' | null
  >(null);

  // MCP config origin state
  const [serverOrigin, setServerOrigin] = useState<string>(getDefaultOrigin);

  // Revoke modal state
  const [revokingToken, setRevokingToken] = useState<APIToken | null>(null);
  const [revoking, setRevoking] = useState(false);

  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const loadTokens = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.auth.listAPITokens({
        includeRevoked,
        page: { page: tokensPage, pageSize: 20 },
      });
      setTokens(res.apiTokens ?? []);
      setPageInfo(res.page);
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setLoading(false);
    }
  }, [includeRevoked, tokensPage, t]);

  const loadTeams = useCallback(async () => {
    try {
      const res = await apiClient.teams.list({
        page: { page: 1, pageSize: 100 },
      });
      setTeams(res.teams ?? []);
    } catch {
      // Teams dropdown is optional; fail silently if user lacks permission.
    }
  }, []);

  useEffect(() => {
    void loadTokens();
  }, [loadTokens]);

  useEffect(() => {
    void loadTeams();
  }, [loadTeams]);

  const teamNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of teams) {
      map.set(item.id, item.name);
    }
    return map;
  }, [teams]);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope)
        ? prev.filter((item) => item !== scope)
        : [...prev, scope],
    );
  };

  const applyPreset = (scopes: readonly string[]) => {
    setSelectedScopes([...scopes]);
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFeedback(null);

    const trimmedName = tokenName.trim();
    if (!trimmedName) {
      setFormError(t('views.admin.tokenNameRequired'));
      return;
    }
    if (selectedScopes.length === 0) {
      setFormError(t('views.admin.tokenScopesRequired'));
      return;
    }

    setCreating(true);
    try {
      const res = await apiClient.auth.createAPIToken({
        name: trimmedName,
        teamId: teamId || undefined,
        scopes: selectedScopes,
        expiresAt: computeExpiresAt(expiration),
      });
      if (res.token) {
        setRevealedToken(res.token);
      }
      setTokenName('');
      setTeamId('');
      await loadTokens();
    } catch (err) {
      setFormError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setCreating(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokingToken) return;
    setRevoking(true);
    setFeedback(null);
    try {
      await apiClient.auth.revokeAPIToken(revokingToken.id);
      const name = revokingToken.name;
      setRevokingToken(null);
      setFeedback({
        type: 'success',
        message: t('views.admin.tokenRevoked', { name }),
      });
      await loadTokens();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setRevoking(false);
    }
  };

  const handleCopyText = async (
    target: 'token' | 'http' | 'stdio',
    text: string,
  ) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedTarget(target);
      setTimeout(() => {
        setCopiedTarget((prev) => (prev === target ? null : prev));
      }, 1800);
    } catch {
      // Ignore clipboard failures in restricted environments.
    }
  };

  const httpConfigJson = useMemo(
    () =>
      buildStreamableHttpMcpConfig(
        serverOrigin,
        revealedToken ?? '<YOUR_SECRA_TOKEN>',
      ),
    [serverOrigin, revealedToken],
  );

  const stdioConfigJson = useMemo(
    () =>
      buildStdioMcpConfig(serverOrigin, revealedToken ?? '<YOUR_SECRA_TOKEN>'),
    [serverOrigin, revealedToken],
  );

  return (
    <div className="space-y-6">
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

      {/* One-Time Plaintext Token Reveal Banner */}
      {revealedToken && (
        <div
          role="region"
          aria-label={t('views.admin.tokenRevealTitle')}
          className="rounded-lg border border-amber-400/60 bg-amber-950/35 p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-semibold text-amber-100">
                  {t('views.admin.tokenRevealTitle')}
                </h3>
                <p className="mt-0.5 text-xs text-amber-200/85">
                  {t('views.admin.tokenRevealWarning')}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setRevealedToken(null)}
              className="text-xs text-amber-200/80 hover:text-amber-100"
            >
              {t('common.close')}
            </button>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <code
              data-testid="revealed-api-token"
              className="min-w-0 flex-1 overflow-x-auto rounded border border-amber-500/40 bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300"
            >
              {revealedToken}
            </code>
            <button
              type="button"
              onClick={() => void handleCopyText('token', revealedToken)}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-400/60 bg-amber-500/20 px-3 py-2 text-xs font-semibold text-amber-100 hover:bg-amber-500/30"
            >
              {copiedTarget === 'token' ? (
                <>
                  <Check
                    className="h-3.5 w-3.5 text-emerald-300"
                    aria-hidden="true"
                  />
                  <span>{t('common.copied')}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('views.admin.copyToken')}</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Create Scoped API Token Form */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/65 p-5">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">
            {t('views.admin.createTokenTitle')}
          </h2>
        </div>
        <p className="mt-0.5 text-xs text-slate-400">
          {t('views.admin.createTokenSubtitle')}
        </p>

        <form
          onSubmit={(e) => void handleCreateToken(e)}
          className="mt-4 space-y-4"
        >
          {formError && (
            <div
              role="alert"
              className="rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
            >
              {formError}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label
                htmlFor="token-name-input"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.tokenNameLabel')} *
              </label>
              <input
                id="token-name-input"
                type="text"
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder={t('views.admin.tokenNamePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="token-team-select"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.tokenTeamScopeLabel')}
              </label>
              <select
                id="token-team-select"
                value={teamId}
                onChange={(e) => setTeamId(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">{t('views.admin.tokenTeamOrgWide')}</option>
                {teams.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name} ({item.slug})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="token-expiration-select"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.tokenExpirationLabel')}
              </label>
              <select
                id="token-expiration-select"
                value={expiration}
                onChange={(e) =>
                  setExpiration(e.target.value as ExpirationOption)
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="30d">{t('views.admin.exp30d')}</option>
                <option value="90d">{t('views.admin.exp90d')}</option>
                <option value="365d">{t('views.admin.exp365d')}</option>
                <option value="never">{t('views.admin.expNever')}</option>
              </select>
            </div>
          </div>

          {/* Quick Permission Presets */}
          <div>
            <span className="mb-1.5 block text-xs font-medium text-slate-300">
              {t('views.admin.tokenPresetsLabel')}
            </span>
            <div className="flex flex-wrap gap-2">
              {TOKEN_SCOPE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset.scopes)}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:bg-cyan-500/10 hover:text-cyan-200"
                >
                  {t(preset.labelKey)}
                </button>
              ))}
            </div>
          </div>

          {/* Scope Checkboxes */}
          <div>
            <span className="mb-1.5 block text-xs font-medium text-slate-300">
              {t('views.admin.tokenScopesLabel')} *
            </span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {ALL_API_SCOPES.map(({ scope, descKey }) => {
                const checked = selectedScopes.includes(scope);
                return (
                  <label
                    key={scope}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-md border p-2.5 text-xs transition-colors ${
                      checked
                        ? 'border-cyan-500/50 bg-cyan-950/25'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleScope(scope)}
                      className="mt-0.5 h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
                    />
                    <span className="min-w-0">
                      <code className="block font-mono text-[11px] font-semibold text-cyan-200">
                        {scope}
                      </code>
                      <span className="mt-0.5 block text-[11px] text-slate-400">
                        {t(descKey)}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/50 bg-emerald-500/20 px-4 py-2 text-xs font-semibold text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-50"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {creating
                  ? t('views.admin.creatingToken')
                  : t('views.admin.createTokenButton')}
              </span>
            </button>
          </div>
        </form>
      </section>

      {/* Active & Revoked Tokens Table */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-100">
            {t('views.admin.tokensListTitle')}
          </h2>
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={includeRevoked}
                onChange={(e) => {
                  setIncludeRevoked(e.target.checked);
                  setTokensPage(1);
                }}
                className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
              />
              <span>{t('views.admin.showRevokedTokens')}</span>
            </label>
            <button
              type="button"
              onClick={() => void loadTokens()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{t('common.refresh')}</span>
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingPanel rows={4} />
        ) : error ? (
          <ErrorPanel message={error} onRetry={() => void loadTokens()} />
        ) : tokens.length === 0 ? (
          <EmptyPanel
            title={t('views.admin.emptyTokensTitle')}
            description={t('views.admin.emptyTokensDesc')}
          />
        ) : (
          <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-2.5">
                      {t('views.admin.colTokenName')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenPrefix')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenTeam')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenScopes')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenExpires')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenLastUsed')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colTokenStatus')}
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-right">
                      {t('common.actions')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {tokens.map((tok) => {
                    const isRevoked = Boolean(tok.revokedAt);
                    const teamLabel = tok.teamId
                      ? teamNameById.get(tok.teamId) ?? tok.teamId
                      : t('views.admin.tokenTeamOrgWide');

                    return (
                      <tr
                        key={tok.id}
                        className="transition-colors hover:bg-slate-800/35"
                      >
                        <td className="px-4 py-3 font-medium text-slate-100">
                          {tok.name}
                        </td>
                        <td className="px-3 py-3">
                          <code className="rounded bg-slate-950 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
                            {tok.tokenPrefix}…
                          </code>
                        </td>
                        <td className="px-3 py-3 text-slate-300">
                          {teamLabel}
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex flex-wrap gap-1">
                            {(tok.scopes ?? []).map((sc) => (
                              <span
                                key={sc}
                                className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                              >
                                {sc}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-slate-400">
                          {tok.expiresAt
                            ? formatTimestamp(tok.expiresAt, timezone, locale, {
                                dateOnly: true,
                              })
                            : t('views.admin.neverExpires')}
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-slate-400">
                          {tok.lastUsedAt
                            ? formatTimestamp(tok.lastUsedAt, timezone, locale)
                            : t('views.admin.neverUsed')}
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-semibold ${
                              isRevoked
                                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                                : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            }`}
                          >
                            {isRevoked
                              ? t('views.admin.tokenStatusRevoked')
                              : t('views.admin.tokenStatusActive')}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right">
                          {!isRevoked && (
                            <button
                              type="button"
                              onClick={() => setRevokingToken(tok)}
                              aria-label={`${t('views.admin.revokeToken')} ${tok.name}`}
                              className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
                            >
                              <ShieldOff
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              <span>{t('views.admin.revokeToken')}</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {pageInfo && (
              <Pagination
                page={tokensPage}
                pageInfo={pageInfo}
                onPageChange={setTokensPage}
                disabled={loading}
              />
            )}
          </div>
        )}
      </section>

      {/* One-Click Copy MCP Client Config Generator */}
      <section className="space-y-4 rounded-lg border border-cyan-500/30 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Bot className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-100">
                {t('views.admin.mcpConfigTitle')}
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.mcpConfigSubtitle')}
            </p>
          </div>

          <div className="min-w-[220px]">
            <label
              htmlFor="mcp-server-origin"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              {t('views.admin.mcpServerOriginLabel')}
            </label>
            <input
              id="mcp-server-origin"
              type="url"
              value={serverOrigin}
              onChange={(e) => setServerOrigin(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Streamable HTTP MCP JSON */}
          <div className="flex flex-col rounded-lg border border-slate-800 bg-slate-950/85">
            <div className="flex items-start justify-between gap-2 border-b border-slate-800 px-4 py-3">
              <div>
                <h3 className="text-xs font-semibold text-cyan-200">
                  {t('views.admin.mcpHttpTitle')}
                </h3>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {t('views.admin.mcpHttpSubtitle')}
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleCopyText('http', httpConfigJson)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25"
              >
                {copiedTarget === 'http' ? (
                  <>
                    <Check
                      className="h-3.5 w-3.5 text-emerald-400"
                      aria-hidden="true"
                    />
                    <span>{t('common.copied')}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('views.admin.copyHttpConfig')}</span>
                  </>
                )}
              </button>
            </div>
            <pre
              data-testid="mcp-http-config-json"
              className="flex-1 overflow-x-auto p-4 font-mono text-[11px] leading-relaxed text-slate-200"
            >
              {httpConfigJson}
            </pre>
          </div>

          {/* CLI stdio MCP JSON */}
          <div className="flex flex-col rounded-lg border border-slate-800 bg-slate-950/85">
            <div className="flex items-start justify-between gap-2 border-b border-slate-800 px-4 py-3">
              <div>
                <div className="flex items-center gap-1.5">
                  <Terminal
                    className="h-3.5 w-3.5 text-violet-300"
                    aria-hidden="true"
                  />
                  <h3 className="text-xs font-semibold text-violet-200">
                    {t('views.admin.mcpStdioTitle')}
                  </h3>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {t('views.admin.mcpStdioSubtitle')}
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleCopyText('stdio', stdioConfigJson)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-violet-500/40 bg-violet-500/15 px-2.5 py-1.5 text-[11px] font-semibold text-violet-200 hover:bg-violet-500/25"
              >
                {copiedTarget === 'stdio' ? (
                  <>
                    <Check
                      className="h-3.5 w-3.5 text-emerald-400"
                      aria-hidden="true"
                    />
                    <span>{t('common.copied')}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('views.admin.copyStdioConfig')}</span>
                  </>
                )}
              </button>
            </div>
            <pre
              data-testid="mcp-stdio-config-json"
              className="flex-1 overflow-x-auto p-4 font-mono text-[11px] leading-relaxed text-slate-200"
            >
              {stdioConfigJson}
            </pre>
          </div>
        </div>
      </section>

      {/* 6 Core MCP Tools Quick Reference Card */}
      <section className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
        <div className="border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-100">
              {t('views.admin.mcpToolsTitle')}
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            {t('views.admin.mcpToolsSubtitle')}
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
              <tr>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.admin.colMcpTool')}
                </th>
                <th scope="col" className="px-3 py-2.5">
                  {t('views.admin.colMcpScope')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.admin.colMcpDesc')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {CORE_MCP_TOOLS.map((tool) => (
                <tr key={tool.name} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5">
                    <code className="font-mono text-xs font-semibold text-cyan-300">
                      {tool.name}
                    </code>
                  </td>
                  <td className="px-3 py-2.5">
                    <code className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                      {tool.scopes}
                    </code>
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    {t(tool.descKey)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Revoke Token Confirmation Modal */}
      {revokingToken && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="revoke-token-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="revoke-token-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.admin.revokeToken')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.admin.revokeTokenConfirm', {
                name: revokingToken.name,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={revoking}
                onClick={() => setRevokingToken(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                disabled={revoking}
                onClick={() => void handleConfirmRevoke()}
                className="rounded-md border border-rose-500/60 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 disabled:opacity-50"
              >
                {t('views.admin.revokeToken')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default TokensMcpPanel;
