'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  XCircle,
} from 'lucide-react';
import { RegionBadge } from '@/components/intel/Badges';
import { formatTimestamp } from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import {
  CollectorRunStatus,
  TrustTier,
  type PageResponse,
} from '@/lib/gen/v2/common';
import type { CollectorRun, Source } from '@/lib/gen/v2/source';
import { CustomSourceModal } from './CustomSourceModal';

export interface CollectorsPanelProps {
  timezone: string;
}

const RUN_STATUS_STYLES: Record<CollectorRunStatus, string> = {
  [CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED]:
    'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  [CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED]:
    'border-rose-500/45 bg-rose-500/15 text-rose-300',
  [CollectorRunStatus.COLLECTOR_RUN_STATUS_PARTIAL]:
    'border-amber-500/45 bg-amber-500/15 text-amber-300',
  [CollectorRunStatus.COLLECTOR_RUN_STATUS_RUNNING]:
    'border-cyan-500/45 bg-cyan-500/15 text-cyan-200',
  [CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED]:
    'border-slate-700 bg-slate-800/70 text-slate-400',
  [CollectorRunStatus.UNRECOGNIZED]:
    'border-slate-700 bg-slate-800/70 text-slate-400',
};

const RUN_STATUS_FILTER_OPTIONS: readonly CollectorRunStatus[] = [
  CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
  CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED,
  CollectorRunStatus.COLLECTOR_RUN_STATUS_PARTIAL,
  CollectorRunStatus.COLLECTOR_RUN_STATUS_RUNNING,
];

function getRunStatusKey(status?: CollectorRunStatus): TranslationKey {
  switch (status) {
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_RUNNING:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_RUNNING';
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_SUCCEEDED';
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_FAILED';
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_PARTIAL:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_PARTIAL';
    default:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED';
  }
}

function getTrustTierKey(tier?: TrustTier): TranslationKey {
  switch (tier) {
    case TrustTier.TRUST_TIER_OFFICIAL:
      return 'trustTier.TRUST_TIER_OFFICIAL';
    case TrustTier.TRUST_TIER_TRUSTED:
      return 'trustTier.TRUST_TIER_TRUSTED';
    case TrustTier.TRUST_TIER_REVIEW_REQUIRED:
      return 'trustTier.TRUST_TIER_REVIEW_REQUIRED';
    default:
      return 'trustTier.TRUST_TIER_UNSPECIFIED';
  }
}

function extractScheduleCron(source: Source): string {
  const raw = source.config?.schedule_cron;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim();
  }
  return '—';
}

function formatRunDuration(
  startedAt: string | undefined,
  finishedAt: string | undefined,
  inProgressLabel: string,
): string {
  if (!startedAt) {
    return '—';
  }
  if (!finishedAt) {
    return inProgressLabel;
  }
  const startMs = Date.parse(startedAt);
  const endMs = Date.parse(finishedAt);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) {
    return '—';
  }
  const diffMs = endMs - startMs;
  if (diffMs < 1000) {
    return `${diffMs}ms`;
  }
  const seconds = diffMs / 1000;
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`;
  }
  const mins = Math.floor(seconds / 60);
  const remSec = Math.round(seconds % 60);
  return `${mins}m ${remSec}s`;
}

export function CollectorsPanel({ timezone }: CollectorsPanelProps) {
  const { t, locale } = useI18n();

  const [sources, setSources] = useState<Source[]>([]);
  const [sourcesLoading, setSourcesLoading] = useState(true);
  const [sourcesError, setSourcesError] = useState<string | null>(null);

  const [runs, setRuns] = useState<CollectorRun[]>([]);
  const [runsPageInfo, setRunsPageInfo] = useState<PageResponse | undefined>(
    undefined,
  );
  const [runsLoading, setRunsLoading] = useState(true);
  const [runsError, setRunsError] = useState<string | null>(null);

  const [selectedSourceId, setSelectedSourceId] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<CollectorRunStatus | ''>('');
  const [runsPage, setRunsPage] = useState(1);

  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [triggeringId, setTriggeringId] = useState<string | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [deletingSource, setDeletingSource] = useState<Source | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const loadSources = useCallback(async () => {
    setSourcesLoading(true);
    setSourcesError(null);
    try {
      const res = await apiClient.sources.list({
        page: { page: 1, pageSize: 100 },
      });
      setSources(res.sources ?? []);
    } catch (err) {
      setSourcesError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setSourcesLoading(false);
    }
  }, [t]);

  const loadRuns = useCallback(async () => {
    setRunsLoading(true);
    setRunsError(null);
    try {
      const statusParam = statusFilter || undefined;
      const res = selectedSourceId
        ? await apiClient.sources.listRuns({
            sourceId: selectedSourceId,
            status: statusParam,
            page: { page: runsPage, pageSize: 15 },
          })
        : await apiClient.sources.listAllRuns({
            status: statusParam,
            page: { page: runsPage, pageSize: 15 },
          });
      setRuns(res.runs ?? []);
      setRunsPageInfo(res.page);
    } catch (err) {
      setRunsError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setRunsLoading(false);
    }
  }, [selectedSourceId, statusFilter, runsPage, t]);

  useEffect(() => {
    void loadSources();
  }, [loadSources]);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  const handleToggleEnabled = async (source: Source) => {
    setTogglingId(source.id);
    setFeedback(null);
    try {
      const nextEnabled = !source.enabled;
      const res = await apiClient.sources.update({
        id: source.id,
        enabled: nextEnabled,
      });
      const updated = res.source;
      setSources((prev) =>
        prev.map((item) =>
          item.id === source.id
            ? updated ?? { ...item, enabled: nextEnabled }
            : item,
        ),
      );
      setFeedback({
        type: 'success',
        message: t('views.admin.sourceToggled', {
          name: source.name,
          state: nextEnabled ? t('common.enabled') : t('common.disabled'),
        }),
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleTriggerCollector = async (source: Source) => {
    setTriggeringId(source.id);
    setFeedback(null);
    try {
      const res = await apiClient.sources.trigger({
        id: source.id,
        isBackfill: false,
      });
      const run = res.run;
      setFeedback({
        type: 'success',
        message: t('views.admin.triggerSuccess', {
          slug: source.slug,
          status: t(getRunStatusKey(run?.status)),
          fetched: run?.itemsFetched ?? 0,
          upserted: run?.itemsUpserted ?? 0,
        }),
      });
      await Promise.all([loadSources(), loadRuns()]);
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setTriggeringId(null);
    }
  };

  const handleConfirmDeleteSource = async () => {
    if (!deletingSource) return;
    setDeleting(true);
    setFeedback(null);
    try {
      await apiClient.sources.delete(deletingSource.id);
      const deletedName = deletingSource.name;
      if (selectedSourceId === deletingSource.id) {
        setSelectedSourceId('');
      }
      setDeletingSource(null);
      setFeedback({
        type: 'success',
        message: t('views.admin.sourceDeleted', { name: deletedName }),
      });
      await Promise.all([loadSources(), loadRuns()]);
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setDeleting(false);
    }
  };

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

      {/* Sources & Collectors Section */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {t('views.admin.sourcesSectionTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.sourcesSectionSubtitle')}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadSources()}
              disabled={sourcesLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${sourcesLoading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{t('common.refresh')}</span>
            </button>
            <button
              type="button"
              onClick={() => setShowCreateModal(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('views.admin.addCustomSource')}</span>
            </button>
          </div>
        </div>

        {sourcesLoading ? (
          <LoadingPanel rows={5} />
        ) : sourcesError ? (
          <ErrorPanel message={sourcesError} onRetry={() => void loadSources()} />
        ) : sources.length === 0 ? (
          <EmptyPanel
            title={t('views.admin.emptySourcesTitle')}
            description={t('views.admin.emptySourcesDesc')}
          />
        ) : (
          <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-2.5">
                      {t('views.admin.colSourceName')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceRegion')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceProtocol')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourcePriority')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceTrustTier')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceSchedule')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceEnabled')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colSourceHealth')}
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-right">
                      {t('common.actions')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {sources.map((src) => {
                    const statusStyle =
                      RUN_STATUS_STYLES[src.lastRunStatus] ??
                      RUN_STATUS_STYLES[
                        CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED
                      ];
                    return (
                      <tr
                        key={src.id}
                        className="transition-colors hover:bg-slate-800/35"
                      >
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-medium text-slate-100">
                              {src.name}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                                src.builtIn
                                  ? 'border-slate-700 bg-slate-950 text-slate-400'
                                  : 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                              }`}
                            >
                              {src.builtIn
                                ? t('views.admin.builtInBadge')
                                : t('views.admin.customBadge')}
                            </span>
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                            {src.slug}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <RegionBadge region={src.region} showCodeOnly />
                        </td>
                        <td className="px-3 py-3">
                          <code className="rounded bg-slate-950 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                            {src.protocol || '—'}
                          </code>
                        </td>
                        <td className="px-3 py-3 font-mono text-slate-200">
                          #{src.priorityRank}
                        </td>
                        <td className="px-3 py-3">
                          <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[10px] font-medium text-slate-300">
                            {t(getTrustTierKey(src.trustTier))}
                          </span>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-slate-300">
                          {extractScheduleCron(src)}
                        </td>
                        <td className="px-3 py-3">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={src.enabled}
                            aria-label={`${src.name} ${t('views.admin.colSourceEnabled')}`}
                            disabled={togglingId === src.id}
                            onClick={() => void handleToggleEnabled(src)}
                            className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50 ${
                              src.enabled
                                ? 'border-emerald-500/60 bg-emerald-500/30'
                                : 'border-slate-700 bg-slate-800'
                            }`}
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
                                src.enabled
                                  ? 'translate-x-4 bg-emerald-300'
                                  : 'translate-x-0.5 bg-slate-400'
                              }`}
                            />
                          </button>
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusStyle}`}
                            >
                              {t(getRunStatusKey(src.lastRunStatus))}
                            </span>
                            {src.lastError && (
                              <span
                                title={t('views.admin.lastErrorTooltip', {
                                  error: src.lastError,
                                })}
                                aria-label={t('views.admin.lastErrorTooltip', {
                                  error: src.lastError,
                                })}
                                className="inline-flex cursor-help items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-300"
                              >
                                <AlertCircle
                                  className="h-3 w-3 shrink-0"
                                  aria-hidden="true"
                                />
                                <span className="max-w-[140px] truncate">
                                  {src.lastError}
                                </span>
                              </span>
                            )}
                          </div>
                          <div className="mt-1 flex items-center gap-1 font-mono text-[10px] text-slate-400">
                            <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span>
                              {src.lastSuccessAt
                                ? formatTimestamp(
                                    src.lastSuccessAt,
                                    timezone,
                                    locale,
                                  )
                                : t('views.admin.neverSynced')}
                            </span>
                          </div>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={triggeringId === src.id}
                              onClick={() => void handleTriggerCollector(src)}
                              aria-label={`${t('views.admin.triggerNow')} ${src.slug}`}
                              className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                            >
                              <Play className="h-3 w-3" aria-hidden="true" />
                              <span>
                                {triggeringId === src.id
                                  ? t('views.admin.triggering')
                                  : t('views.admin.triggerNow')}
                              </span>
                            </button>
                            {!src.builtIn && (
                              <button
                                type="button"
                                onClick={() => setDeletingSource(src)}
                                aria-label={`${t('common.delete')} ${src.name}`}
                                className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                              >
                                <Trash2 className="h-3 w-3" aria-hidden="true" />
                                <span>{t('common.delete')}</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Collector Run Logs Section */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {t('views.admin.runsSectionTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.runsSectionSubtitle')}
            </p>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <div>
              <label
                htmlFor="runs-source-filter"
                className="mb-1 block text-[11px] font-medium text-slate-400"
              >
                {t('views.admin.runsSourceFilter')}
              </label>
              <select
                id="runs-source-filter"
                value={selectedSourceId}
                onChange={(e) => {
                  setSelectedSourceId(e.target.value);
                  setRunsPage(1);
                }}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">{t('common.all')}</option>
                {sources.map((src) => (
                  <option key={src.id} value={src.id}>
                    {src.name} ({src.slug})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="runs-status-filter"
                className="mb-1 block text-[11px] font-medium text-slate-400"
              >
                {t('views.admin.runsStatusFilter')}
              </label>
              <select
                id="runs-status-filter"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value as CollectorRunStatus | '');
                  setRunsPage(1);
                }}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">{t('common.all')}</option>
                {RUN_STATUS_FILTER_OPTIONS.map((st) => (
                  <option key={st} value={st}>
                    {t(getRunStatusKey(st))}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={() => void loadRuns()}
              disabled={runsLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${runsLoading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{t('common.refresh')}</span>
            </button>
          </div>
        </div>

        {runsLoading ? (
          <LoadingPanel rows={4} />
        ) : runsError ? (
          <ErrorPanel message={runsError} onRetry={() => void loadRuns()} />
        ) : runs.length === 0 ? (
          <EmptyPanel
            title={t('views.admin.emptyRunsTitle')}
            description={t('views.admin.emptyRunsDesc')}
          />
        ) : (
          <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-2.5">
                      {t('views.admin.colRunSource')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colRunStatus')}
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-right">
                      {t('views.admin.colRunFetched')}
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-right">
                      {t('views.admin.colRunUpserted')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colRunDuration')}
                    </th>
                    <th scope="col" className="px-3 py-2.5">
                      {t('views.admin.colRunStartedAt')}
                    </th>
                    <th scope="col" className="px-4 py-2.5">
                      {t('views.admin.colRunError')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {runs.map((run) => {
                    const statusStyle =
                      RUN_STATUS_STYLES[run.status] ??
                      RUN_STATUS_STYLES[
                        CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED
                      ];
                    return (
                      <tr
                        key={run.id}
                        className="transition-colors hover:bg-slate-800/35"
                      >
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-1.5">
                            <code className="font-mono text-xs font-medium text-slate-200">
                              {run.sourceSlug || run.sourceId}
                            </code>
                            {run.isBackfill && (
                              <span className="rounded border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-medium text-indigo-200">
                                {t('views.admin.runBackfillBadge')}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-semibold ${statusStyle}`}
                          >
                            {t(getRunStatusKey(run.status))}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-slate-200">
                          {run.itemsFetched}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-cyan-300">
                          {run.itemsUpserted}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-300">
                          {formatRunDuration(
                            run.startedAt,
                            run.finishedAt,
                            t('views.admin.runInProgress'),
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                          {formatTimestamp(run.startedAt, timezone, locale)}
                        </td>
                        <td className="px-4 py-2.5">
                          {run.errorMessage ? (
                            <span
                              title={run.errorMessage}
                              className="block max-w-xs truncate font-mono text-[11px] text-rose-300"
                            >
                              {run.errorMessage}
                            </span>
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

            {runsPageInfo && (
              <Pagination
                page={runsPage}
                pageInfo={runsPageInfo}
                onPageChange={setRunsPage}
                disabled={runsLoading}
              />
            )}
          </div>
        )}
      </section>

      {/* Add Custom Source Modal */}
      {showCreateModal && (
        <CustomSourceModal
          onClose={() => setShowCreateModal(false)}
          onCreated={(created) => {
            setShowCreateModal(false);
            setFeedback({
              type: 'success',
              message: t('views.admin.sourceCreated', { name: created.name }),
            });
            void loadSources();
          }}
        />
      )}

      {/* Delete Custom Source Confirm Modal */}
      {deletingSource && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-source-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-source-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.admin.deleteSourceTitle')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.admin.deleteSourceConfirm', {
                name: deletingSource.name,
                slug: deletingSource.slug,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeletingSource(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDeleteSource()}
                className="rounded-md border border-rose-500/60 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 disabled:opacity-50"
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

export default CollectorsPanel;
