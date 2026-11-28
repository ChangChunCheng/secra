'use client';

import Link from 'next/link';
import { ArrowRight, ExternalLink, Globe2 } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { PreCveBadge, RegionBadge, SeverityBadge } from './Badges';
import { formatTimestamp, isSafeHttpUrl } from './format';

export interface RecentAdvisoryStreamProps {
  advisories: Advisory[];
  timezone: string;
}

export function RecentAdvisoryStream({
  advisories,
  timezone,
}: RecentAdvisoryStreamProps) {
  const { t, locale } = useI18n();

  return (
    <section
      aria-labelledby="recent-advisories-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Globe2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="recent-advisories-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.dashboard.recentAdvisories')}
          </h2>
        </div>

        <Link
          href="/advisories"
          className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 transition-colors hover:text-cyan-300"
        >
          <span>{t('common.viewAll')}</span>
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </div>

      {advisories.length === 0 ? (
        <p className="px-4 py-8 text-center text-xs text-slate-400">
          {t('views.dashboard.noRecentAdvisories')}
        </p>
      ) : (
        <ul className="divide-y divide-slate-800/80">
          {advisories.map((adv) => {
            const isPreCve = !adv.cveIds || adv.cveIds.length === 0;
            const detailHref = `/advisories/detail?id=${encodeURIComponent(adv.id)}`;
            return (
              <li
                key={adv.id}
                className="flex flex-col gap-2 px-4 py-3 transition-colors hover:bg-slate-800/35 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <RegionBadge region={adv.region} showCodeOnly />
                    <span className="rounded border border-slate-700/80 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {adv.sourceSlug || adv.sourceName}
                    </span>
                    <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                    {isPreCve && <PreCveBadge />}
                    {adv.externalId && (
                      <span className="font-mono text-[11px] text-slate-400">
                        {adv.externalId}
                      </span>
                    )}
                  </div>

                  <div>
                    <Link
                      href={detailHref}
                      className="text-sm font-medium text-slate-100 transition-colors hover:text-cyan-300"
                    >
                      {adv.title}
                    </Link>
                    {adv.summary && (
                      <p className="mt-0.5 line-clamp-2 text-xs text-slate-400">
                        {adv.summary}
                      </p>
                    )}
                  </div>

                  {!isPreCve && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      {adv.cveIds.slice(0, 6).map((cveId) => (
                        <Link
                          key={cveId}
                          href={`/vulnerabilities/${encodeURIComponent(cveId)}`}
                          className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300 transition-colors hover:border-cyan-400/60 hover:bg-cyan-500/20"
                        >
                          {cveId}
                        </Link>
                      ))}
                      {adv.cveIds.length > 6 && (
                        <span className="font-mono text-[11px] text-slate-400">
                          +{adv.cveIds.length - 6}
                        </span>
                      )}
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 items-center justify-between gap-3 sm:flex-col sm:items-end">
                  <time
                    dateTime={adv.publishedAt || adv.createdAt || ''}
                    className="font-mono text-[11px] whitespace-nowrap text-slate-400"
                  >
                    {formatTimestamp(adv.publishedAt || adv.createdAt, timezone, locale)}
                  </time>
                  {isSafeHttpUrl(adv.sourceUrl) && (
                    <a
                      href={adv.sourceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] text-slate-400 transition-colors hover:text-cyan-300"
                    >
                      <span>{t('views.vulnerabilities.openSourceUrl')}</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

export default RecentAdvisoryStream;
