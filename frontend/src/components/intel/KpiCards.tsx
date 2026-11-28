'use client';

import Link from 'next/link';
import {
  AlertOctagon,
  ArrowUpRight,
  Flame,
  Server,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import type { DashboardStats } from '@/lib/gen/v2/vulnerability';
import { Severity } from '@/lib/gen/v2/common';
import { formatCount, parseCount } from './format';

export interface KpiCardsProps {
  stats: DashboardStats;
  activeTeamSlug?: string | null;
}

export function KpiCards({ stats, activeTeamSlug }: KpiCardsProps) {
  const { t, locale } = useI18n();

  const confirmedCount = parseCount(stats.teamConfirmedExposureCount);
  const exposuresHref = activeTeamSlug
    ? `/teams/${encodeURIComponent(activeTeamSlug)}/assets`
    : '/vulnerabilities?onlyExposed=true';

  const cards = [
    {
      id: 'critical',
      label: t('views.dashboard.kpiCritical'),
      value: formatCount(stats.criticalCount, locale),
      href: `/vulnerabilities?severity=${Severity.SEVERITY_CRITICAL}`,
      icon: AlertOctagon,
      accentBorder: 'border-rose-500/35 hover:border-rose-400/60',
      iconBg: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
      valueColor: 'text-rose-200',
      subtext: null as string | null,
    },
    {
      id: 'high',
      label: t('views.dashboard.kpiHigh'),
      value: formatCount(stats.highCount, locale),
      href: `/vulnerabilities?severity=${Severity.SEVERITY_HIGH}`,
      icon: ShieldAlert,
      accentBorder: 'border-orange-500/35 hover:border-orange-400/60',
      iconBg: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
      valueColor: 'text-orange-200',
      subtext: null as string | null,
    },
    {
      id: 'kev',
      label: t('views.dashboard.kpiKev'),
      value: formatCount(stats.kevCount, locale),
      href: '/vulnerabilities?kev=true',
      icon: Flame,
      accentBorder: 'border-red-500/40 hover:border-red-400/70',
      iconBg: 'bg-red-500/15 text-red-400 border-red-500/35',
      valueColor: 'text-red-200',
      subtext: t('common.exploitationSignal'),
    },
    {
      id: 'pre-cve',
      label: t('views.dashboard.kpiPreCve'),
      value: formatCount(stats.preCveAdvisoryCount, locale),
      href: '/advisories?tab=pre-cve',
      icon: Sparkles,
      accentBorder: 'border-fuchsia-500/35 hover:border-fuchsia-400/60',
      iconBg: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
      valueColor: 'text-fuchsia-200',
      subtext: t('common.preCve'),
    },
    {
      id: 'exposures',
      label: t('views.dashboard.kpiTeamExposures'),
      value: formatCount(stats.teamExposureCount, locale),
      href: exposuresHref,
      icon: Server,
      accentBorder: 'border-cyan-500/35 hover:border-cyan-400/60',
      iconBg: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
      valueColor: 'text-cyan-100',
      subtext:
        confirmedCount > 0
          ? `${t('views.dashboard.kpiConfirmedExposures')}: ${formatCount(confirmedCount, locale)}`
          : t('views.dashboard.viewTeamAssets'),
    },
  ];

  return (
    <div
      className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5"
      aria-label={t('views.dashboard.title')}
    >
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <Link
            key={card.id}
            href={card.href}
            className={`group flex flex-col justify-between rounded-lg border bg-slate-900/75 p-4 transition-all hover:bg-slate-900 ${card.accentBorder}`}
          >
            <div className="flex items-start justify-between gap-2">
              <div
                className={`flex h-8 w-8 items-center justify-center rounded-md border ${card.iconBg}`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
              </div>
              <ArrowUpRight
                className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-slate-200"
                aria-hidden="true"
              />
            </div>

            <div className="mt-4">
              <p className={`font-mono text-2xl font-bold tracking-tight ${card.valueColor}`}>
                {card.value}
              </p>
              <p className="mt-1 text-xs font-medium text-slate-300">{card.label}</p>
              {card.subtext && (
                <p className="mt-1 truncate text-[11px] text-slate-400">{card.subtext}</p>
              )}
            </div>
          </Link>
        );
      })}
    </div>
  );
}

export default KpiCards;
