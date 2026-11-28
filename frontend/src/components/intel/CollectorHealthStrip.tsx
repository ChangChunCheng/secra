'use client';

import { Activity, AlertCircle } from 'lucide-react';
import { useI18n } from '@/i18n';
import { CollectorRunStatus } from '@/lib/gen/v2/common';
import type { Source } from '@/lib/gen/v2/source';
import type { CollectorHealthSummary } from '@/lib/gen/v2/vulnerability';
import { RegionBadge } from './Badges';
import { formatTimestamp } from './format';

export interface CollectorHealthItem {
  sourceId: string;
  sourceSlug: string;
  sourceName: string;
  region: string;
  enabled: boolean;
  lastStatus: CollectorRunStatus;
  lastSuccessAt?: string;
  lastError: string;
}

export function mergeCollectorHealth(
  summaries: CollectorHealthSummary[] = [],
  sources: Source[] = [],
): CollectorHealthItem[] {
  const byKey = new Map<string, CollectorHealthItem>();

  for (const s of sources) {
    const key = s.id || s.slug;
    byKey.set(key, {
      sourceId: s.id,
      sourceSlug: s.slug,
      sourceName: s.name || s.slug,
      region: s.region || 'GLOBAL',
      enabled: s.enabled,
      lastStatus: s.lastRunStatus,
      lastSuccessAt: s.lastSuccessAt,
      lastError: s.lastError || '',
    });
  }

  for (const h of summaries) {
    const key = h.sourceId || h.sourceSlug;
    const existing = byKey.get(key);
    byKey.set(key, {
      sourceId: h.sourceId || existing?.sourceId || key,
      sourceSlug: h.sourceSlug || existing?.sourceSlug || key,
      sourceName: h.sourceName || existing?.sourceName || h.sourceSlug,
      region: h.region || existing?.region || 'GLOBAL',
      enabled: h.enabled,
      lastStatus: h.lastStatus,
      lastSuccessAt: h.lastSuccessAt ?? existing?.lastSuccessAt,
      lastError: h.lastError || existing?.lastError || '',
    });
  }

  return Array.from(byKey.values()).sort((a, b) => {
    if (a.enabled !== b.enabled) {
      return a.enabled ? -1 : 1;
    }
    return a.sourceName.localeCompare(b.sourceName);
  });
}

function getStatusVisual(item: CollectorHealthItem) {
  if (!item.enabled) {
    return {
      dot: 'bg-slate-500',
      ring: 'border-slate-800 bg-slate-900/50',
      labelColor: 'text-slate-400',
      state: 'disabled' as const,
    };
  }
  if (
    item.lastStatus === CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED ||
    item.lastError.trim().length > 0
  ) {
    return {
      dot: 'bg-rose-500',
      ring: 'border-rose-500/35 bg-rose-950/20',
      labelColor: 'text-rose-300',
      state: 'error' as const,
    };
  }
  if (item.lastStatus === CollectorRunStatus.COLLECTOR_RUN_STATUS_PARTIAL) {
    return {
      dot: 'bg-amber-400',
      ring: 'border-amber-500/35 bg-amber-950/20',
      labelColor: 'text-amber-300',
      state: 'partial' as const,
    };
  }
  if (item.lastStatus === CollectorRunStatus.COLLECTOR_RUN_STATUS_RUNNING) {
    return {
      dot: 'bg-cyan-400 animate-pulse',
      ring: 'border-cyan-500/35 bg-cyan-950/20',
      labelColor: 'text-cyan-300',
      state: 'healthy' as const,
    };
  }
  return {
    dot: 'bg-emerald-400',
    ring: 'border-slate-800 bg-slate-900/75',
    labelColor: 'text-emerald-300',
    state: 'healthy' as const,
  };
}

function getCollectorStatusTextKey(status: CollectorRunStatus) {
  switch (status) {
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_RUNNING:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_RUNNING' as const;
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_SUCCEEDED' as const;
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_FAILED' as const;
    case CollectorRunStatus.COLLECTOR_RUN_STATUS_PARTIAL:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_PARTIAL' as const;
    default:
      return 'collectorStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED' as const;
  }
}

export interface CollectorHealthStripProps {
  items: CollectorHealthItem[];
  timezone: string;
}

export function CollectorHealthStrip({ items, timezone }: CollectorHealthStripProps) {
  const { t, locale } = useI18n();

  const disabledCount = items.filter((item) => !item.enabled).length;
  const failedCount = items.filter(
    (item) =>
      item.enabled &&
      (item.lastStatus === CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED ||
        item.lastError.trim().length > 0),
  ).length;
  const healthyCount = items.length - disabledCount - failedCount;

  return (
    <section
      aria-labelledby="collector-health-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="collector-health-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.dashboard.collectorHealth')}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] font-medium">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
            {t('views.dashboard.collectorHealthyCount', { count: healthyCount })}
          </span>
          {failedCount > 0 && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-rose-300">
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" aria-hidden="true" />
              {t('views.dashboard.collectorFailedCount', { count: failedCount })}
            </span>
          )}
          {disabledCount > 0 && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-slate-400">
              <span className="h-1.5 w-1.5 rounded-full bg-slate-500" aria-hidden="true" />
              {t('views.dashboard.collectorDisabledCount', { count: disabledCount })}
            </span>
          )}
        </div>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-slate-400">
          {t('views.dashboard.noCollectors')}
        </p>
      ) : (
        <div className="grid grid-cols-1 gap-2.5 p-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {items.map((item) => {
            const visual = getStatusVisual(item);
            const statusText = !item.enabled
              ? t('common.disabled')
              : t(getCollectorStatusTextKey(item.lastStatus));
            const lastSyncText = item.lastSuccessAt
              ? t('views.dashboard.lastSuccess', {
                  time: formatTimestamp(item.lastSuccessAt, timezone, locale),
                })
              : t('views.dashboard.neverRun');

            return (
              <div
                key={item.sourceId || item.sourceSlug}
                title={item.lastError ? `${t('views.dashboard.collectorErrorLabel')}: ${item.lastError}` : undefined}
                className={`group relative flex flex-col justify-between rounded-md border px-3 py-2.5 transition-colors ${visual.ring}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${visual.dot}`}
                        aria-hidden="true"
                      />
                      <span className="truncate text-xs font-semibold text-slate-100">
                        {item.sourceName}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-1.5">
                      <span className="font-mono text-[10px] text-slate-400">
                        {item.sourceSlug}
                      </span>
                      <RegionBadge region={item.region} showCodeOnly />
                    </div>
                  </div>
                  <span className={`shrink-0 text-[10px] font-semibold ${visual.labelColor}`}>
                    {statusText}
                  </span>
                </div>

                <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-2 text-[10px] text-slate-400">
                  <span className="truncate">{lastSyncText}</span>
                  {item.lastError && (
                    <span
                      className="inline-flex shrink-0 items-center gap-1 rounded bg-rose-500/15 px-1.5 py-0.5 text-rose-300"
                      title={item.lastError}
                      aria-label={`${t('views.dashboard.collectorErrorLabel')}: ${item.lastError}`}
                    >
                      <AlertCircle className="h-3 w-3" aria-hidden="true" />
                      <span className="max-w-[110px] truncate">{item.lastError}</span>
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export default CollectorHealthStrip;
