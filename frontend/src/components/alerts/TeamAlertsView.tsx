'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Bell, History, Send } from 'lucide-react';
import { EmptyPanel } from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { AlertRule, NotificationChannel } from '@/lib/gen/v2/alert';
import { selectTeam } from '@/lib/slices/team';
import { useAppDispatch, useAppSelector } from '@/lib/store';
import { AlertRulesPanel } from './AlertRulesPanel';
import { DeliveryHistoryPanel } from './DeliveryHistoryPanel';
import { NotificationChannelsPanel } from './NotificationChannelsPanel';

type AlertsTab = 'channels' | 'rules' | 'deliveries';

export interface TeamAlertsViewProps {
  routeSlug?: string;
}

function readTeamSlugFromLocation(): string {
  if (typeof window === 'undefined') {
    return '';
  }
  const match = /^\/teams\/([^/]+)\/alerts\/?$/.exec(window.location.pathname);
  if (!match?.[1]) {
    return '';
  }
  try {
    return decodeURIComponent(match[1]).trim();
  } catch {
    return match[1].trim();
  }
}

export function TeamAlertsView({ routeSlug }: TeamAlertsViewProps) {
  const { t } = useI18n();
  const dispatch = useAppDispatch();
  const { teams, activeTeamId, activeTeamSlug, activeTeamName } =
    useAppSelector((state) => state.team);
  const timezone = useAppSelector((state) => state.ui.timezone);
  const effectiveRouteSlug = readTeamSlugFromLocation() || routeSlug;

  const resolvedTeam = useMemo(() => {
    const decodedSlug = effectiveRouteSlug
      ? decodeURIComponent(effectiveRouteSlug)
      : '';
    if (decodedSlug && decodedSlug !== 'default') {
      const bySlug = teams.find((item) => item.teamSlug === decodedSlug);
      if (bySlug) {
        return bySlug;
      }
    }
    if (activeTeamId) {
      const byId = teams.find((item) => item.teamId === activeTeamId);
      if (byId) {
        return byId;
      }
      return {
        teamId: activeTeamId,
        teamSlug: activeTeamSlug ?? decodedSlug ?? 'default',
        teamName: activeTeamName ?? activeTeamSlug ?? decodedSlug ?? 'Team',
      };
    }
    return teams[0] ?? null;
  }, [effectiveRouteSlug, teams, activeTeamId, activeTeamSlug, activeTeamName]);

  useEffect(() => {
    if (
      resolvedTeam &&
      resolvedTeam.teamId !== activeTeamId &&
      teams.some((item) => item.teamId === resolvedTeam.teamId)
    ) {
      dispatch(selectTeam(resolvedTeam.teamId));
    }
  }, [resolvedTeam, activeTeamId, teams, dispatch]);

  const teamId = resolvedTeam?.teamId ?? null;
  const teamLabel = resolvedTeam?.teamName || resolvedTeam?.teamSlug || '';

  const [activeTab, setActiveTab] = useState<AlertsTab>('channels');

  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [channelsLoading, setChannelsLoading] = useState(false);
  const [channelsError, setChannelsError] = useState<string | null>(null);

  const [rules, setRules] = useState<AlertRule[]>([]);
  const [rulesLoading, setRulesLoading] = useState(false);
  const [rulesError, setRulesError] = useState<string | null>(null);

  const loadChannels = useCallback(async () => {
    if (!teamId) {
      setChannels([]);
      return;
    }
    setChannelsLoading(true);
    setChannelsError(null);
    try {
      const res = await apiClient.alerts.listChannels({
        teamId,
        page: { page: 1, pageSize: 100 },
      });
      setChannels(res.channels ?? []);
    } catch (err) {
      setChannelsError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setChannelsLoading(false);
    }
  }, [teamId, t]);

  const loadRules = useCallback(async () => {
    if (!teamId) {
      setRules([]);
      return;
    }
    setRulesLoading(true);
    setRulesError(null);
    try {
      const res = await apiClient.alerts.listRules({
        teamId,
        page: { page: 1, pageSize: 100 },
      });
      setRules(res.rules ?? []);
    } catch (err) {
      setRulesError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setRulesLoading(false);
    }
  }, [teamId, t]);

  useEffect(() => {
    void loadChannels();
    void loadRules();
  }, [loadChannels, loadRules]);

  if (!teamId) {
    return (
      <div className="space-y-4">
        <header>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            {t('views.teamAlerts.title')}
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {t('views.teamAlerts.subtitle')}
          </p>
        </header>
        <EmptyPanel
          title={t('views.teamAlerts.noTeamTitle')}
          description={t('views.teamAlerts.noTeamDescription')}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <header>
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            {t('views.teamAlerts.title')}
          </h1>
          {teamLabel && (
            <span className="rounded-md border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-xs font-medium text-sky-200">
              {teamLabel}
            </span>
          )}
        </div>
        <p className="mt-1 text-xs text-slate-400">
          {t('views.teamAlerts.subtitle')}
        </p>
      </header>

      {/* 3-Tab Navigation */}
      <div
        role="tablist"
        aria-label={t('views.teamAlerts.title')}
        className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'channels'}
          onClick={() => setActiveTab('channels')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'channels'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <Send className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAlerts.channelsTab')}</span>
          <span className="rounded-full bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
            {channels.length}
          </span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'rules'}
          onClick={() => setActiveTab('rules')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'rules'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <Bell className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAlerts.rulesTab')}</span>
          <span className="rounded-full bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
            {rules.length}
          </span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'deliveries'}
          onClick={() => setActiveTab('deliveries')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'deliveries'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <History className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAlerts.deliveriesTab')}</span>
        </button>
      </div>

      {/* Tab Body */}
      {activeTab === 'channels' && (
        <NotificationChannelsPanel
          teamId={teamId}
          channels={channels}
          loading={channelsLoading}
          error={channelsError}
          onReload={loadChannels}
        />
      )}

      {activeTab === 'rules' && (
        <AlertRulesPanel
          teamId={teamId}
          timezone={timezone}
          rules={rules}
          channels={channels}
          loading={rulesLoading}
          error={rulesError}
          onReload={loadRules}
        />
      )}

      {activeTab === 'deliveries' && (
        <DeliveryHistoryPanel
          teamId={teamId}
          timezone={timezone}
          channels={channels}
          rules={rules}
        />
      )}
    </div>
  );
}

export default TeamAlertsView;
