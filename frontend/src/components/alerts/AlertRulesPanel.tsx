'use client';

import { useState } from 'react';
import { Bell, Clock, Pencil, Plus, Trash2 } from 'lucide-react';
import {
  KEVBadge,
  MatchConfidenceBadge,
  PreCveBadge,
  RegionBadge,
  SeverityBadge,
} from '@/components/intel/Badges';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { AlertRule, NotificationChannel } from '@/lib/gen/v2/alert';
import { DeliveryMode, MatchConfidence, Severity } from '@/lib/gen/v2/common';
import { AlertRuleModal } from './AlertRuleModal';

export interface AlertRulesPanelProps {
  teamId: string;
  timezone: string;
  rules: AlertRule[];
  channels: NotificationChannel[];
  loading: boolean;
  error: string | null;
  onReload: () => Promise<void>;
}

export function AlertRulesPanel({
  teamId,
  timezone,
  rules,
  channels,
  loading,
  error,
  onReload,
}: AlertRulesPanelProps) {
  const { t } = useI18n();

  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null);
  const [deletingRule, setDeletingRule] = useState<AlertRule | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const channelMap = new Map(channels.map((ch) => [ch.id, ch]));

  const handleToggleEnabled = async (rule: AlertRule) => {
    setTogglingId(rule.id);
    setFeedback(null);
    try {
      await apiClient.alerts.updateRule({
        teamId,
        id: rule.id,
        enabled: !rule.enabled,
      });
      await onReload();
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

  const handleSaved = async (rule: AlertRule, isEdit: boolean) => {
    setModalOpen(false);
    setEditingRule(null);
    setFeedback({
      type: 'success',
      message: isEdit
        ? t('views.teamAlerts.ruleUpdated', { name: rule.name })
        : t('views.teamAlerts.ruleCreated', { name: rule.name }),
    });
    await onReload();
  };

  const handleConfirmDelete = async () => {
    if (!deletingRule) return;
    setDeleting(true);
    setFeedback(null);
    try {
      await apiClient.alerts.deleteRule(teamId, deletingRule.id);
      const deletedName = deletingRule.name;
      setDeletingRule(null);
      setFeedback({
        type: 'success',
        message: t('views.teamAlerts.ruleDeleted', { name: deletedName }),
      });
      await onReload();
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-slate-400">
          {t('views.teamAlerts.emptyRulesDesc')}
        </p>
        <button
          type="button"
          onClick={() => {
            setEditingRule(null);
            setModalOpen(true);
          }}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAlerts.addRule')}</span>
        </button>
      </div>

      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/45 bg-emerald-950/30 text-emerald-100'
              : 'border-rose-500/45 bg-rose-950/30 text-rose-100'
          }`}
        >
          <span>{feedback.message}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-[11px] opacity-80 hover:opacity-100"
          >
            {t('common.close')}
          </button>
        </div>
      )}

      {loading ? (
        <LoadingPanel rows={4} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void onReload()} />
      ) : rules.length === 0 ? (
        <EmptyPanel
          title={t('views.teamAlerts.emptyRulesTitle')}
          description={t('views.teamAlerts.emptyRulesDesc')}
          action={
            <button
              type="button"
              onClick={() => {
                setEditingRule(null);
                setModalOpen(true);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('views.teamAlerts.addRule')}</span>
            </button>
          }
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/60">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
              <tr>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.teamAlerts.colRuleName')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.teamAlerts.colRuleConditions')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.teamAlerts.colRuleChannels')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.teamAlerts.colRuleDelivery')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('common.status')}
                </th>
                <th scope="col" className="px-4 py-2.5 text-right">
                  {t('common.actions')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {rules.map((rule) => {
                const cond = rule.conditions;
                const isDigest =
                  rule.deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST;

                return (
                  <tr
                    key={rule.id}
                    className="transition-colors hover:bg-slate-800/35"
                  >
                    <td className="px-4 py-3 font-semibold text-slate-100">
                      {rule.name}
                    </td>

                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {cond?.minSeverity &&
                          cond.minSeverity !==
                            Severity.SEVERITY_UNSPECIFIED && (
                            <SeverityBadge severity={cond.minSeverity} />
                          )}
                        {cond?.matchTeamAssets && (
                          <span className="rounded border border-sky-500/40 bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-medium text-sky-200">
                            {t('common.assets')}
                          </span>
                        )}
                        {cond?.matchTeamAssets &&
                          cond.minMatchConfidence &&
                          cond.minMatchConfidence !==
                            MatchConfidence.MATCH_CONFIDENCE_UNSPECIFIED && (
                            <MatchConfidenceBadge
                              confidence={cond.minMatchConfidence}
                            />
                          )}
                        {cond?.kevOnly && <KEVBadge compact />}
                        {cond?.includePreCve && <PreCveBadge />}
                        {cond?.regions?.map((reg) => (
                          <RegionBadge key={reg} region={reg} showCodeOnly />
                        ))}
                        {cond?.sourceSlugs?.map((slug) => (
                          <span
                            key={slug}
                            className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {slug}
                          </span>
                        ))}
                      </div>
                    </td>

                    <td className="px-4 py-3">
                      {rule.channelIds && rule.channelIds.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {rule.channelIds.map((chId) => {
                            const ch = channelMap.get(chId);
                            return (
                              <span
                                key={chId}
                                className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200"
                              >
                                {ch ? ch.name : chId}
                              </span>
                            );
                          })}
                        </div>
                      ) : (
                        <span className="text-slate-500">{t('common.none')}</span>
                      )}
                    </td>

                    <td className="px-4 py-3">
                      {isDigest ? (
                        <div className="space-y-0.5">
                          <span className="inline-flex items-center gap-1 font-medium text-cyan-200">
                            <Clock className="h-3 w-3" aria-hidden="true" />
                            <span>{t('views.teamAlerts.deliveryDigest')}</span>
                          </span>
                          <p className="font-mono text-[10px] text-slate-400">
                            {rule.digestCron || '0 9 * * *'} ·{' '}
                            {rule.timezone || 'UTC'}
                          </p>
                        </div>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-medium text-slate-200">
                          <Bell
                            className="h-3 w-3 text-cyan-400"
                            aria-hidden="true"
                          />
                          <span>{t('views.teamAlerts.deliveryImmediate')}</span>
                        </span>
                      )}
                    </td>

                    <td className="px-4 py-3">
                      <button
                        type="button"
                        disabled={togglingId === rule.id}
                        onClick={() => void handleToggleEnabled(rule)}
                        aria-pressed={rule.enabled}
                        className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold transition-colors ${
                          rule.enabled
                            ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                            : 'border-slate-700 bg-slate-800 text-slate-400 hover:bg-slate-700'
                        }`}
                      >
                        {rule.enabled
                          ? t('common.enabled')
                          : t('common.disabled')}
                      </button>
                    </td>

                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingRule(rule);
                            setModalOpen(true);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-slate-100"
                        >
                          <Pencil className="h-3 w-3" aria-hidden="true" />
                          <span>{t('common.edit')}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeletingRule(rule)}
                          className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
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
      )}

      {modalOpen && (
        <AlertRuleModal
          teamId={teamId}
          defaultTimezone={timezone}
          channels={channels}
          editingRule={editingRule}
          onClose={() => {
            setModalOpen(false);
            setEditingRule(null);
          }}
          onSaved={(rule, isEdit) => void handleSaved(rule, isEdit)}
        />
      )}

      {deletingRule && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-rule-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-rule-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('common.delete')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.teamAlerts.deleteRuleConfirm', {
                name: deletingRule.name,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeletingRule(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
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

export default AlertRulesPanel;
