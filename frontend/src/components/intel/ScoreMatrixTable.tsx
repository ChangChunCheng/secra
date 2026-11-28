'use client';

import Link from 'next/link';
import { Award, Scale } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { SourceScoreEntry } from '@/lib/gen/v2/vulnerability';
import { RegionBadge, SeverityBadge } from './Badges';
import { formatCvssScore, formatTimestamp } from './format';

export interface ScoreMatrixTableProps {
  entries: SourceScoreEntry[];
  timezone: string;
}

export function ScoreMatrixTable({ entries, timezone }: ScoreMatrixTableProps) {
  const { t, locale } = useI18n();

  const sorted = [...(entries ?? [])].sort((a, b) => {
    if (a.isCanonical !== b.isCanonical) {
      return a.isCanonical ? -1 : 1;
    }
    return a.priorityRank - b.priorityRank;
  });

  return (
    <section
      aria-labelledby="score-matrix-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Scale className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="score-matrix-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.vulnerabilities.scoreMatrix')}
          </h2>
        </div>
        <span className="font-mono text-[11px] text-slate-400">
          {t('views.vulnerabilities.sourcesCount', { count: sorted.length })}
        </span>
      </div>

      {sorted.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-slate-400">
          {t('views.vulnerabilities.noScoreMatrix')}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="bg-slate-900/90 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
              <tr>
                <th scope="col" className="px-4 py-2.5">
                  {t('common.source')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.vulnerabilities.priorityRank')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.advisories.colSeverity')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.vulnerabilities.cvssScore')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('views.vulnerabilities.cvssVector')}
                </th>
                <th scope="col" className="px-4 py-2.5">
                  {t('common.publishedAt')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {sorted.map((entry) => {
                const rowKey = `${entry.sourceId}-${entry.advisoryId}-${entry.externalId}`;
                return (
                  <tr
                    key={rowKey}
                    data-canonical={entry.isCanonical ? 'true' : 'false'}
                    className={
                      entry.isCanonical
                        ? 'bg-cyan-500/10 ring-1 ring-inset ring-cyan-500/35'
                        : 'transition-colors hover:bg-slate-800/35'
                    }
                  >
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <RegionBadge region={entry.region} showCodeOnly />
                        <div>
                          <div className="flex items-center gap-1.5">
                            <span className="font-semibold text-slate-100">
                              {entry.sourceName || entry.sourceSlug}
                            </span>
                            {entry.isCanonical && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-cyan-400/50 bg-cyan-500/20 px-2 py-0.5 text-[10px] font-semibold text-cyan-200">
                                <Award className="h-3 w-3" aria-hidden="true" />
                                {t('views.vulnerabilities.canonicalWinner')}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px] text-slate-400">
                            <span>{entry.sourceSlug}</span>
                            {entry.advisoryId && (
                              <>
                                <span>·</span>
                                <Link
                                  href={`/advisories/detail?id=${encodeURIComponent(entry.advisoryId)}`}
                                  className="text-cyan-400 hover:underline"
                                >
                                  {entry.externalId || entry.advisoryId}
                                </Link>
                              </>
                            )}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      #{entry.priorityRank}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={entry.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-slate-100">
                      {formatCvssScore(entry.cvssScore)}
                    </td>
                    <td className="px-4 py-3">
                      {entry.cvssVector ? (
                        <code className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          {entry.cvssVector}
                        </code>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] whitespace-nowrap text-slate-400">
                      {formatTimestamp(entry.publishedAt, timezone, locale)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export default ScoreMatrixTable;
