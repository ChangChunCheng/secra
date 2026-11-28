'use client';

import { useState } from 'react';
import Link from 'next/link';
import {
  ArrowUpDown,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  FileText,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { RegionBadge, SeverityBadge } from './Badges';
import { formatTimestamp, isSafeHttpUrl } from './format';
import { MarkdownBlock } from './MarkdownBlock';

export interface AdvisoryTimelineProps {
  advisories: Advisory[];
  timezone: string;
}

export function AdvisoryTimeline({
  advisories,
  timezone,
}: AdvisoryTimelineProps) {
  const { t, locale } = useI18n();
  const [newestFirst, setNewestFirst] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const sorted = [...(advisories ?? [])].sort((a, b) => {
    const timeA = Date.parse(a.publishedAt || a.createdAt || '') || 0;
    const timeB = Date.parse(b.publishedAt || b.createdAt || '') || 0;
    return newestFirst ? timeB - timeA : timeA - timeB;
  });

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <section
      aria-labelledby="advisory-timeline-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Clock className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="advisory-timeline-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.vulnerabilities.timeline')}
          </h2>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
            {sorted.length}
          </span>
        </div>

        {sorted.length > 1 && (
          <button
            type="button"
            onClick={() => setNewestFirst((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
            <span>
              {newestFirst
                ? t('views.vulnerabilities.timelineNewestFirst')
                : t('views.vulnerabilities.timelineChronological')}
            </span>
          </button>
        )}
      </div>

      {sorted.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-slate-400">
          {t('views.vulnerabilities.noTimeline')}
        </p>
      ) : (
        <ol className="relative space-y-4 p-4 before:absolute before:top-6 before:bottom-6 before:left-[23px] before:w-px before:bg-slate-800">
          {sorted.map((adv) => {
            const isExpanded = Boolean(expandedIds[adv.id]);
            const hasExpandableBody = Boolean(
              (adv.contentMarkdown && adv.contentMarkdown.trim().length > 0) ||
                (adv.remediation && adv.remediation.trim().length > 0),
            );
            const ts = adv.publishedAt || adv.createdAt;

            return (
              <li key={adv.id} className="relative pl-8">
                <span
                  aria-hidden="true"
                  className="absolute top-3 left-1.5 h-3 w-3 rounded-full border-2 border-cyan-400 bg-slate-950"
                />
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 transition-colors hover:border-slate-700">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <RegionBadge region={adv.region} />
                      <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-200">
                        {adv.sourceName || adv.sourceSlug}
                      </span>
                      <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                      {adv.externalId && (
                        <span className="font-mono text-[11px] text-slate-400">
                          {adv.externalId}
                        </span>
                      )}
                    </div>
                    <time
                      dateTime={ts || ''}
                      className="font-mono text-[11px] whitespace-nowrap text-slate-400"
                    >
                      {formatTimestamp(ts, timezone, locale)}
                    </time>
                  </div>

                  <h3 className="mt-2 text-sm font-medium text-slate-100">
                    {adv.title}
                  </h3>

                  {adv.summary && (
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">
                      {adv.summary}
                    </p>
                  )}

                  <div className="mt-3 flex flex-wrap items-center gap-3 text-xs">
                    {hasExpandableBody && (
                      <button
                        type="button"
                        onClick={() => toggleExpand(adv.id)}
                        aria-expanded={isExpanded}
                        className="inline-flex items-center gap-1 font-medium text-cyan-400 transition-colors hover:text-cyan-300"
                      >
                        {isExpanded ? (
                          <>
                            <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t('views.vulnerabilities.collapseMarkdown')}</span>
                          </>
                        ) : (
                          <>
                            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t('views.vulnerabilities.expandMarkdown')}</span>
                          </>
                        )}
                      </button>
                    )}

                    <Link
                      href={`/advisories/detail?id=${encodeURIComponent(adv.id)}`}
                      className="inline-flex items-center gap-1 text-slate-400 transition-colors hover:text-slate-200"
                    >
                      <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t('views.vulnerabilities.openAdvisoryDetail')}</span>
                    </Link>

                    {isSafeHttpUrl(adv.sourceUrl) && (
                      <a
                        href={adv.sourceUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-slate-400 transition-colors hover:text-cyan-300"
                      >
                        <span>{t('views.vulnerabilities.openSourceUrl')}</span>
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    )}
                  </div>

                  {isExpanded && hasExpandableBody && (
                    <div className="mt-3 space-y-3 border-t border-slate-800 pt-3">
                      {adv.contentMarkdown && (
                        <MarkdownBlock content={adv.contentMarkdown} />
                      )}
                      {adv.remediation && (
                        <div className="rounded-md border border-emerald-500/30 bg-emerald-950/20 p-3">
                          <div className="mb-1 text-[11px] font-semibold tracking-wide text-emerald-300 uppercase">
                            {t('views.advisories.remediation')}
                          </div>
                          <MarkdownBlock content={adv.remediation} />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

export default AdvisoryTimeline;
