'use client';

import { useState } from 'react';
import {
  CheckCircle2,
  Mail,
  MessageSquare,
  Pencil,
  Plus,
  Send,
  Trash2,
  Webhook,
  XCircle,
} from 'lucide-react';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { NotificationChannel } from '@/lib/gen/v2/alert';
import { ChannelType } from '@/lib/gen/v2/common';
import { ChannelFormModal, getChannelTypeLabelKey } from './ChannelFormModal';

const CHANNEL_BADGE_STYLES: Record<ChannelType, string> = {
  [ChannelType.CHANNEL_TYPE_EMAIL]:
    'border-sky-500/40 bg-sky-500/15 text-sky-200',
  [ChannelType.CHANNEL_TYPE_SLACK]:
    'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
  [ChannelType.CHANNEL_TYPE_TEAMS]:
    'border-indigo-500/40 bg-indigo-500/15 text-indigo-200',
  [ChannelType.CHANNEL_TYPE_DISCORD]:
    'border-violet-500/40 bg-violet-500/15 text-violet-200',
  [ChannelType.CHANNEL_TYPE_WEBHOOK]:
    'border-amber-500/40 bg-amber-500/15 text-amber-200',
  [ChannelType.CHANNEL_TYPE_UNSPECIFIED]:
    'border-slate-700 bg-slate-800 text-slate-300',
  [ChannelType.UNRECOGNIZED]: 'border-slate-700 bg-slate-800 text-slate-300',
};

function summarizeChannelTarget(channel: NotificationChannel): string {
  const cfg = channel.config;
  if (!cfg) return '—';
  if (channel.channelType === ChannelType.CHANNEL_TYPE_EMAIL) {
    const rec = cfg.recipients ?? cfg.to;
    if (Array.isArray(rec)) return rec.join(', ');
    if (typeof rec === 'string') return rec;
  }
  const url =
    (typeof cfg.webhook_url === 'string' && cfg.webhook_url) ||
    (typeof cfg.url === 'string' && cfg.url) ||
    '';
  if (url) {
    try {
      const parsed = new URL(url);
      return `${parsed.origin}${parsed.pathname.slice(0, 24)}${parsed.pathname.length > 24 ? '…' : ''}`;
    } catch {
      return url;
    }
  }
  return '—';
}

function ChannelIcon({ type }: { type: ChannelType }) {
  if (type === ChannelType.CHANNEL_TYPE_EMAIL) {
    return <Mail className="h-3.5 w-3.5" aria-hidden="true" />;
  }
  if (type === ChannelType.CHANNEL_TYPE_WEBHOOK) {
    return <Webhook className="h-3.5 w-3.5" aria-hidden="true" />;
  }
  return <MessageSquare className="h-3.5 w-3.5" aria-hidden="true" />;
}

interface TestResultState {
  success: boolean;
  message: string;
  latencyMs?: number;
}

export interface NotificationChannelsPanelProps {
  teamId: string;
  channels: NotificationChannel[];
  loading: boolean;
  error: string | null;
  onReload: () => Promise<void>;
}

export function NotificationChannelsPanel({
  teamId,
  channels,
  loading,
  error,
  onReload,
}: NotificationChannelsPanelProps) {
  const { t } = useI18n();

  const [modalOpen, setModalOpen] = useState(false);
  const [editingChannel, setEditingChannel] =
    useState<NotificationChannel | null>(null);
  const [deletingChannel, setDeletingChannel] =
    useState<NotificationChannel | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<
    Record<string, TestResultState>
  >({});
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const handleToggleEnabled = async (channel: NotificationChannel) => {
    setTogglingId(channel.id);
    setFeedback(null);
    try {
      await apiClient.alerts.updateChannel({
        teamId,
        id: channel.id,
        enabled: !channel.enabled,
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

  const handleTestSend = async (channel: NotificationChannel) => {
    setTestingId(channel.id);
    try {
      const res = await apiClient.alerts.testChannel({
        teamId,
        id: channel.id,
        message: `SECRA test notification for ${channel.name}`,
      });
      setTestResults((prev) => ({
        ...prev,
        [channel.id]: {
          success: res.success,
          message: res.message || (res.success ? 'OK' : t('errors.unexpected')),
          latencyMs: res.latencyMs,
        },
      }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [channel.id]: {
          success: false,
          message:
            err instanceof ApiError || err instanceof Error
              ? err.message
              : t('errors.unexpected'),
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingChannel) return;
    setDeleting(true);
    setFeedback(null);
    try {
      await apiClient.alerts.deleteChannel(teamId, deletingChannel.id);
      const deletedName = deletingChannel.name;
      setDeletingChannel(null);
      setFeedback({
        type: 'success',
        message: t('views.teamAlerts.channelDeleted', { name: deletedName }),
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

  const handleSaved = async (channel: NotificationChannel, isEdit: boolean) => {
    setModalOpen(false);
    setEditingChannel(null);
    setFeedback({
      type: 'success',
      message: isEdit
        ? t('views.teamAlerts.channelUpdated', { name: channel.name })
        : t('views.teamAlerts.channelCreated', { name: channel.name }),
    });
    await onReload();
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-slate-400">
          {t('views.teamAlerts.emptyChannelsDesc')}
        </p>
        <button
          type="button"
          onClick={() => {
            setEditingChannel(null);
            setModalOpen(true);
          }}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAlerts.addChannel')}</span>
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
      ) : channels.length === 0 ? (
        <EmptyPanel
          title={t('views.teamAlerts.emptyChannelsTitle')}
          description={t('views.teamAlerts.emptyChannelsDesc')}
          action={
            <button
              type="button"
              onClick={() => {
                setEditingChannel(null);
                setModalOpen(true);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('views.teamAlerts.addChannel')}</span>
            </button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {channels.map((channel) => {
            const testResult = testResults[channel.id];
            const isTesting = testingId === channel.id;
            const badgeStyle =
              CHANNEL_BADGE_STYLES[channel.channelType] ??
              CHANNEL_BADGE_STYLES[ChannelType.CHANNEL_TYPE_UNSPECIFIED];

            return (
              <article
                key={channel.id}
                data-testid={`channel-card-${channel.id}`}
                className="flex flex-col justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4"
              >
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-slate-100">
                          {channel.name}
                        </h3>
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold ${badgeStyle}`}
                        >
                          <ChannelIcon type={channel.channelType} />
                          <span>
                            {t(getChannelTypeLabelKey(channel.channelType))}
                          </span>
                        </span>
                      </div>
                      <p className="break-all font-mono text-[11px] text-slate-400">
                        {summarizeChannelTarget(channel)}
                      </p>
                    </div>

                    <button
                      type="button"
                      disabled={togglingId === channel.id}
                      onClick={() => void handleToggleEnabled(channel)}
                      aria-pressed={channel.enabled}
                      className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold transition-colors ${
                        channel.enabled
                          ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                          : 'border-slate-700 bg-slate-800 text-slate-400 hover:bg-slate-700'
                      }`}
                    >
                      {channel.enabled
                        ? t('common.enabled')
                        : t('common.disabled')}
                    </button>
                  </div>

                  {testResult && (
                    <div
                      role="status"
                      data-testid={`channel-test-result-${channel.id}`}
                      className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[11px] ${
                        testResult.success
                          ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                          : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
                      }`}
                    >
                      {testResult.success ? (
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <XCircle
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400"
                          aria-hidden="true"
                        />
                      )}
                      <span>
                        {testResult.success
                          ? t('views.teamAlerts.testSendSuccess', {
                              latencyMs: testResult.latencyMs ?? 0,
                              message: testResult.message,
                            })
                          : t('views.teamAlerts.testSendFailed', {
                              message: testResult.message,
                            })}
                      </span>
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                  <button
                    type="button"
                    disabled={isTesting}
                    onClick={() => void handleTestSend(channel)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:opacity-50"
                  >
                    <Send className="h-3 w-3" aria-hidden="true" />
                    <span>
                      {isTesting
                        ? t('views.teamAlerts.testingSend')
                        : t('views.teamAlerts.testSend')}
                    </span>
                  </button>

                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingChannel(channel);
                        setModalOpen(true);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-slate-100"
                    >
                      <Pencil className="h-3 w-3" aria-hidden="true" />
                      <span>{t('common.edit')}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeletingChannel(channel)}
                      className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      <span>{t('common.delete')}</span>
                    </button>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {modalOpen && (
        <ChannelFormModal
          teamId={teamId}
          editingChannel={editingChannel}
          onClose={() => {
            setModalOpen(false);
            setEditingChannel(null);
          }}
          onSaved={(ch, isEdit) => void handleSaved(ch, isEdit)}
        />
      )}

      {deletingChannel && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-channel-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-channel-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('common.delete')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.teamAlerts.deleteChannelConfirm', {
                name: deletingChannel.name,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeletingChannel(null)}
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

export default NotificationChannelsPanel;
