'use client';

import { useCallback, useEffect, useState } from 'react';
import { Bot, Cpu, RefreshCw, Search, ShieldCheck, User } from 'lucide-react';
import { formatTimestamp } from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { AuditLog } from '@/lib/gen/v2/auth';
import type { PageResponse } from '@/lib/gen/v2/common';

export interface AuditLogsPanelProps {
  timezone: string;
}

const RESOURCE_TYPE_OPTIONS = [
  'user',
  'team',
  'source',
  'api_token',
  'advisory',
  'vulnerability',
  'asset',
  'alert_rule',
  'notification_channel',
  'mcp_tool',
] as const;

function getActorTypeKey(actorType: string): TranslationKey {
  switch (actorType.toLowerCase()) {
    case 'agent':
      return 'views.admin.actorAgent';
    case 'system':
      return 'views.admin.actorSystem';
    default:
      return 'views.admin.actorUser';
  }
}

function formatMetadataPreview(
  metadata: { [key: string]: unknown } | undefined,
): string {
  if (!metadata || Object.keys(metadata).length === 0) {
    return '—';
  }
  try {
    return JSON.stringify(metadata);
  } catch {
    return '—';
  }
}

export function AuditLogsPanel({ timezone }: AuditLogsPanelProps) {
  const { t, locale } = useI18n();

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [actionFilter, setActionFilter] = useState('');
  const [resourceTypeFilter, setResourceTypeFilter] = useState('');

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.auth.listAuditLogs({
        action: actionFilter.trim() || undefined,
        resourceType: resourceTypeFilter || undefined,
        page: { page, pageSize: 20 },
      });
      setLogs(res.auditLogs ?? []);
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
  }, [actionFilter, resourceTypeFilter, page, t]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const isMcpQuickActive = actionFilter === 'mcp.tool.';

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">
            {t('views.admin.auditSectionTitle')}
          </h2>
        </div>
        <p className="mt-0.5 text-xs text-slate-400">
          {t('views.admin.auditSectionSubtitle')}
        </p>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3.5">
        <div className="min-w-[220px] flex-1">
          <label
            htmlFor="audit-action-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.admin.auditActionFilter')}
          </label>
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              id="audit-action-filter"
              type="search"
              value={actionFilter}
              onChange={(e) => {
                setActionFilter(e.target.value);
                setPage(1);
              }}
              placeholder={t('views.admin.auditActionPlaceholder')}
              className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="min-w-[160px]">
          <label
            htmlFor="audit-resource-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.admin.auditResourceTypeFilter')}
          </label>
          <select
            id="audit-resource-filter"
            value={resourceTypeFilter}
            onChange={(e) => {
              setResourceTypeFilter(e.target.value);
              setPage(1);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">{t('common.all')}</option>
            {RESOURCE_TYPE_OPTIONS.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => {
            setActionFilter(isMcpQuickActive ? '' : 'mcp.tool.');
            setPage(1);
          }}
          className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
            isMcpQuickActive
              ? 'border-violet-400/70 bg-violet-500/20 text-violet-100'
              : 'border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
          }`}
        >
          <Bot className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.admin.auditQuickMcpFilter')}</span>
        </button>

        <button
          type="button"
          onClick={() => void loadLogs()}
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

      {/* Audit Log Table */}
      {loading ? (
        <LoadingPanel rows={5} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void loadLogs()} />
      ) : logs.length === 0 ? (
        <EmptyPanel
          title={t('views.admin.emptyAuditTitle')}
          description={t('views.admin.emptyAuditDesc')}
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
              <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.admin.colAuditTime')}
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    {t('views.admin.colAuditActor')}
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    {t('views.admin.colAuditAction')}
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    {t('views.admin.colAuditResource')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.admin.colAuditMetadata')}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {logs.map((entry) => {
                  const normalizedActor = (
                    entry.actorType || 'user'
                  ).toLowerCase();
                  const isAgent = normalizedActor === 'agent';
                  const isSystem = normalizedActor === 'system';
                  const isMcpAction = entry.action.startsWith('mcp.tool.');
                  const metaPreview = formatMetadataPreview(entry.metadata);

                  return (
                    <tr
                      key={entry.id}
                      className="transition-colors hover:bg-slate-800/35"
                    >
                      <td className="px-4 py-2.5 font-mono text-[11px] whitespace-nowrap text-slate-400">
                        {formatTimestamp(entry.createdAt, timezone, locale)}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                              isAgent
                                ? 'border-violet-500/45 bg-violet-500/15 text-violet-200'
                                : isSystem
                                  ? 'border-slate-600 bg-slate-800/80 text-slate-300'
                                  : 'border-sky-500/40 bg-sky-500/15 text-sky-200'
                            }`}
                          >
                            {isAgent ? (
                              <Bot className="h-3 w-3" aria-hidden="true" />
                            ) : isSystem ? (
                              <Cpu className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <User className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{t(getActorTypeKey(normalizedActor))}</span>
                          </span>
                          <span className="font-medium text-slate-200">
                            {entry.actorName || entry.actorId || '—'}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <code
                          className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                            isMcpAction
                              ? 'border-violet-500/40 bg-violet-950/50 text-violet-200'
                              : 'border-slate-700 bg-slate-950 text-cyan-300'
                          }`}
                        >
                          {entry.action}
                        </code>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {entry.resourceType && (
                            <span className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                              {entry.resourceType}
                            </span>
                          )}
                          {entry.resourceId && (
                            <code className="max-w-[160px] truncate font-mono text-[11px] text-slate-400">
                              {entry.resourceId}
                            </code>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        {metaPreview !== '—' ? (
                          <code
                            title={metaPreview}
                            className="block max-w-xs truncate rounded bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                          >
                            {metaPreview}
                          </code>
                        ) : (
                          <span className="text-slate-600">—</span>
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
              page={page}
              pageInfo={pageInfo}
              onPageChange={setPage}
              disabled={loading}
            />
          )}
        </div>
      )}
    </div>
  );
}

export default AuditLogsPanel;
