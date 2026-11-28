'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  MinusCircle,
  RefreshCw,
  XCircle,
} from 'lucide-react';
import { formatTimestamp } from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type {
  AlertDelivery,
  AlertRule,
  NotificationChannel,
} from '@/lib/gen/v2/alert';
import type { PageResponse } from '@/lib/gen/v2/common';
import { getChannelTypeLabelKey } from './ChannelFormModal';

export interface DeliveryHistoryPanelProps {
  teamId: string;
  timezone: string;
  channels: NotificationChannel[];
  rules: AlertRule[];
}

export function DeliveryHistoryPanel({
  teamId,
  timezone,
  channels,
  rules,
}: DeliveryHistoryPanelProps) {
  const { t, locale } = useI18n();

  const [statusFilter, setStatusFilter] = useState('');
  const [channelFilter, setChannelFilter] = useState('');
  const [ruleFilter, setRuleFilter] = useState('');
  const [page, setPage] = useState(1);

  const [deliveries, setDeliveries] = useState<AlertDelivery[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDeliveries = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.alerts.listDeliveries({
        teamId,
        status: statusFilter || undefined,
        channelId: channelFilter || undefined,
        alertRuleId: ruleFilter || undefined,
        page: { page, pageSize: 25 },
      });
      setDeliveries(res.deliveries ?? []);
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
  }, [teamId, statusFilter, channelFilter, ruleFilter, page, t]);

  useEffect(() => {
    void loadDeliveries();
  }, [loadDeliveries]);

  const renderStatusBadge = (status: string) => {
    const normalized = status.toLowerCase();
    if (normalized === 'sent' || normalized === 'delivered') {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
          <span>{t('views.teamAlerts.deliveryStatusSent')}</span>
        </span>
      );
    }
    if (normalized === 'failed' || normalized === 'error') {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-300">
          <XCircle className="h-3 w-3" aria-hidden="true" />
          <span>{t('views.teamAlerts.deliveryStatusFailed')}</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-slate-600 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
        <MinusCircle className="h-3 w-3" aria-hidden="true" />
        <span>
          {normalized === 'skipped'
            ? t('views.teamAlerts.deliveryStatusSkipped')
            : status || t('common.unknown')}
        </span>
      </span>
    );
  };

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4">
        <div className="min-w-[140px]">
          <label
            htmlFor="delivery-status-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.teamAlerts.statusFilter')}
          </label>
          <select
            id="delivery-status-filter"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">{t('common.all')}</option>
            <option value="sent">
              {t('views.teamAlerts.deliveryStatusSent')}
            </option>
            <option value="failed">
              {t('views.teamAlerts.deliveryStatusFailed')}
            </option>
            <option value="skipped">
              {t('views.teamAlerts.deliveryStatusSkipped')}
            </option>
          </select>
        </div>

        <div className="min-w-[160px]">
          <label
            htmlFor="delivery-rule-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.teamAlerts.ruleFilter')}
          </label>
          <select
            id="delivery-rule-filter"
            value={ruleFilter}
            onChange={(e) => {
              setRuleFilter(e.target.value);
              setPage(1);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">{t('common.all')}</option>
            {rules.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </div>

        <div className="min-w-[160px]">
          <label
            htmlFor="delivery-channel-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.teamAlerts.channelFilter')}
          </label>
          <select
            id="delivery-channel-filter"
            value={channelFilter}
            onChange={(e) => {
              setChannelFilter(e.target.value);
              setPage(1);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">{t('common.all')}</option>
            {channels.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => void loadDeliveries()}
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

      {/* Table */}
      {loading ? (
        <LoadingPanel rows={5} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void loadDeliveries()} />
      ) : deliveries.length === 0 ? (
        <EmptyPanel
          title={t('views.teamAlerts.emptyDeliveriesTitle')}
          description={t('views.teamAlerts.emptyDeliveriesDesc')}
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
              <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryRule')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryChannel')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryStatus')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryAttempts')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryError')}
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    {t('views.teamAlerts.colDeliveryTime')}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {deliveries.map((item) => (
                  <tr
                    key={item.id}
                    className="transition-colors hover:bg-slate-800/35"
                  >
                    <td className="px-4 py-3 font-medium text-slate-100">
                      {item.alertRuleName || item.alertRuleId || '—'}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-200">
                        {item.channelName || item.channelId || '—'}
                      </div>
                      <span className="font-mono text-[10px] text-slate-400">
                        {t(getChannelTypeLabelKey(item.channelType))}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      {renderStatusBadge(item.status)}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {item.attemptCount}
                    </td>
                    <td className="px-4 py-3">
                      {item.lastError ? (
                        <span
                          title={item.lastError}
                          className="inline-flex max-w-xs items-center gap-1 truncate rounded border border-rose-500/30 bg-rose-950/30 px-2 py-0.5 font-mono text-[11px] text-rose-200"
                        >
                          <AlertCircle
                            className="h-3 w-3 shrink-0 text-rose-400"
                            aria-hidden="true"
                          />
                          <span className="truncate">{item.lastError}</span>
                        </span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(
                        item.sentAt || item.createdAt,
                        timezone,
                        locale,
                      )}
                    </td>
                  </tr>
                ))}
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

export default DeliveryHistoryPanel;
