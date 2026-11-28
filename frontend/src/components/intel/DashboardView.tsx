'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { ClipboardCheck, RefreshCw } from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Source } from '@/lib/gen/v2/source';
import type { DashboardStats } from '@/lib/gen/v2/vulnerability';
import { useAppSelector } from '@/lib/store';
import {
  CollectorHealthStrip,
  mergeCollectorHealth,
} from './CollectorHealthStrip';
import { formatCount, parseCount } from './format';
import { KpiCards } from './KpiCards';
import { RecentAdvisoryStream } from './RecentAdvisoryStream';
import { ErrorPanel, LoadingPanel } from './StatePanels';

export function DashboardView() {
  const { t, locale } = useI18n();
  const activeTeamId = useAppSelector((state) => state.team.activeTeamId);
  const activeTeamSlug = useAppSelector((state) => state.team.activeTeamSlug);
  const timezone = useAppSelector((state) => state.ui.timezone);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [sources, setSources] = useState<Source[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchDashboard = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);

      try {
        const [statsResult, sourcesResult] = await Promise.allSettled([
          apiClient.vulnerabilities.getDashboardStats({
            teamId: activeTeamId ?? '',
            recentLimit: 12,
          }),
          apiClient.sources.list({ page: { page: 1, pageSize: 50 } }),
        ]);

        if (statsResult.status === 'fulfilled') {
          setStats(statsResult.value.stats ?? null);
        } else {
          const reason = statsResult.reason;
          setError(
            reason instanceof ApiError || reason instanceof Error
              ? reason.message
              : t('errors.unexpected'),
          );
        }

        if (sourcesResult.status === 'fulfilled') {
          setSources(sourcesResult.value.sources ?? []);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [activeTeamId, t],
  );

  useEffect(() => {
    void fetchDashboard(false);
  }, [fetchDashboard]);

  const collectorItems = mergeCollectorHealth(stats?.collectorHealth ?? [], sources);
  const pendingReviewCount = parseCount(stats?.pendingReviewCount);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            {t('views.dashboard.title')}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {t('views.dashboard.subtitle')}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {stats && (
            <span className="rounded-md border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 font-mono text-xs text-slate-300">
              {t('views.dashboard.totalVulnerabilities', {
                count: formatCount(stats.totalVulnerabilities, locale),
              })}
            </span>
          )}
          {pendingReviewCount > 0 && (
            <Link
              href="/advisories/review"
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/20"
            >
              <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {t('views.dashboard.kpiPendingReview')}:{' '}
                {formatCount(pendingReviewCount, locale)}
              </span>
            </Link>
          )}
          <button
            type="button"
            onClick={() => void fetchDashboard(true)}
            disabled={loading || refreshing}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{t('common.refresh')}</span>
          </button>
        </div>
      </header>

      {error && (
        <ErrorPanel message={error} onRetry={() => void fetchDashboard(false)} />
      )}

      {loading && !stats ? (
        <LoadingPanel rows={6} />
      ) : (
        <>
          {stats && (
            <KpiCards stats={stats} activeTeamSlug={activeTeamSlug} />
          )}

          <CollectorHealthStrip items={collectorItems} timezone={timezone} />

          <RecentAdvisoryStream
            advisories={stats?.recentAdvisories ?? []}
            timezone={timezone}
          />
        </>
      )}
    </div>
  );
}

export default DashboardView;
