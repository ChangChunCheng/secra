'use client';

import Link from 'next/link';
import { ExternalLink, Shield, Tag } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { AffectedPackagesTable } from './AffectedPackagesTable';
import {
  PreCveBadge,
  RegionBadge,
  ReviewStatusBadge,
  SeverityBadge,
} from './Badges';
import { formatTimestamp, isSafeHttpUrl } from './format';
import { MarkdownBlock } from './MarkdownBlock';

export interface AdvisoryDetailContentProps {
  advisory: Advisory;
  timezone: string;
  compact?: boolean;
}

export function AdvisoryDetailContent({
  advisory,
  timezone,
  compact = false,
}: AdvisoryDetailContentProps) {
  const { t, locale } = useI18n();
  const isPreCve = !advisory.cveIds || advisory.cveIds.length === 0;

  return (
    <div className="space-y-5">
      {/* Header Metadata */}
      <div className="space-y-2.5 border-b border-slate-800 pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <RegionBadge region={advisory.region} />
          <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-200">
            {advisory.sourceName || advisory.sourceSlug}
          </span>
          <SeverityBadge severity={advisory.severity} score={advisory.cvssScore} />
          <ReviewStatusBadge status={advisory.reviewStatus} />
          {isPreCve && <PreCveBadge />}
        </div>

        <h2 className="text-lg font-semibold tracking-tight text-slate-100">
          {advisory.title}
        </h2>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-400">
          {advisory.externalId && (
            <span>
              {t('views.advisories.externalId')}:{' '}
              <code className="font-mono text-slate-200">{advisory.externalId}</code>
            </span>
          )}
          <span>
            {t('common.publishedAt')}:{' '}
            <time dateTime={advisory.publishedAt || ''}>
              {formatTimestamp(advisory.publishedAt || advisory.createdAt, timezone, locale)}
            </time>
          </span>
          {advisory.submittedByName && (
            <span>
              {t('views.advisories.submittedBy', {
                actor: advisory.submittedByName,
              })}
            </span>
          )}
          {isSafeHttpUrl(advisory.sourceUrl) && (
            <a
              href={advisory.sourceUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-medium text-cyan-400 hover:text-cyan-300"
            >
              <span>{t('views.advisories.sourceUrl')}</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
          )}
        </div>

        {advisory.cvssVector && (
          <div className="text-[11px] text-slate-400">
            {t('views.vulnerabilities.cvssVector')}:{' '}
            <code className="rounded bg-slate-950 px-1.5 py-0.5 font-mono text-slate-300">
              {advisory.cvssVector}
            </code>
          </div>
        )}
      </div>

      {/* Linked Vulnerabilities (CVEs) */}
      <div>
        <h3 className="mb-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
          {t('views.advisories.linkedVulnerabilities')}
        </h3>
        {isPreCve ? (
          <p className="rounded-md border border-fuchsia-500/30 bg-fuchsia-500/10 px-3 py-2 text-xs text-fuchsia-200">
            {t('views.advisories.noLinkedCves')}
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {advisory.cveIds.map((cveId) => (
              <Link
                key={cveId}
                href={`/vulnerabilities/${encodeURIComponent(cveId)}`}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs font-semibold text-cyan-300 transition-colors hover:border-cyan-400 hover:bg-cyan-500/20"
              >
                <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{cveId}</span>
              </Link>
            ))}
          </div>
        )}
      </div>

      {/* Summary */}
      {advisory.summary && (
        <div>
          <h3 className="mb-1.5 text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {t('views.advisories.summary')}
          </h3>
          <p className="text-sm leading-relaxed text-slate-200">{advisory.summary}</p>
        </div>
      )}

      {/* Markdown Body */}
      {advisory.contentMarkdown && (
        <div>
          <h3 className="mb-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {t('views.advisories.content')}
          </h3>
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <MarkdownBlock content={advisory.contentMarkdown} />
          </div>
        </div>
      )}

      {/* Remediation */}
      {advisory.remediation && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 p-4">
          <h3 className="mb-2 text-xs font-semibold tracking-wider text-emerald-300 uppercase">
            {t('views.advisories.remediation')}
          </h3>
          <MarkdownBlock content={advisory.remediation} />
        </div>
      )}

      {/* Affected Packages */}
      {advisory.affectedPackages && advisory.affectedPackages.length > 0 && (
        <div>
          <h3 className="mb-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {t('views.vulnerabilities.affectedPackages')}
          </h3>
          <AffectedPackagesTable
            packages={advisory.affectedPackages}
            compact={compact}
          />
        </div>
      )}

      {/* References */}
      {advisory.references && advisory.references.length > 0 && (
        <div>
          <h3 className="mb-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {t('views.vulnerabilities.references')}
          </h3>
          <ul className="space-y-1.5">
            {advisory.references.map((ref, idx) =>
              isSafeHttpUrl(ref.url) ? (
                <li
                  key={ref.id || `${ref.url}-${idx}`}
                  className="flex flex-wrap items-center gap-2 text-xs"
                >
                  <a
                    href={ref.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 break-all text-cyan-400 hover:underline"
                  >
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{ref.url}</span>
                  </a>
                  {ref.tags?.map((tag) => (
                    <span
                      key={tag}
                      className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300"
                    >
                      {tag}
                    </span>
                  ))}
                </li>
              ) : null,
            )}
          </ul>
        </div>
      )}

      {/* Tags */}
      {advisory.tags && advisory.tags.length > 0 && (
        <div>
          <h3 className="mb-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {t('views.advisories.tags')}
          </h3>
          <div className="flex flex-wrap gap-1.5">
            {advisory.tags.map((tag) => (
              <span
                key={tag}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300"
              >
                <Tag className="h-3 w-3 text-slate-500" aria-hidden="true" />
                {tag}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default AdvisoryDetailContent;
