'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  ArrowLeft,
  Check,
  Copy,
  ExternalLink,
  Flame,
  Link2,
  Package,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type {
  CVEDossier,
  TriageNote,
  TriageRecord,
} from '@/lib/gen/v2/vulnerability';
import { useAppSelector } from '@/lib/store';
import { AdvisoryTimeline } from './AdvisoryTimeline';
import { AffectedPackagesTable } from './AffectedPackagesTable';
import { KEVBadge, RegionBadge, SeverityBadge } from './Badges';
import {
  formatCvssScore,
  formatEpssPercent,
  formatEpssPercentile,
  formatTimestamp,
  isSafeHttpUrl,
} from './format';
import { ScoreMatrixTable } from './ScoreMatrixTable';
import { EmptyPanel, ErrorPanel, LoadingPanel } from './StatePanels';
import { TriagePanel } from './TriagePanel';

export interface CveDossierViewProps {
  initialCveId: string;
}

function readCveIdFromLocation(): string {
  if (typeof window === 'undefined') {
    return '';
  }
  const match = /^\/vulnerabilities\/([^/]+)\/?$/.exec(window.location.pathname);
  if (!match?.[1]) {
    return '';
  }
  try {
    return decodeURIComponent(match[1]).trim();
  } catch {
    return match[1].trim();
  }
}

export function CveDossierView({ initialCveId }: CveDossierViewProps) {
  const { t, locale } = useI18n();
  const searchParams = useSearchParams();
  const activeTeamId = useAppSelector((state) => state.team.activeTeamId);
  const activeTeamSlug = useAppSelector((state) => state.team.activeTeamSlug);
  const activeTeamName = useAppSelector((state) => state.team.activeTeamName);
  const timezone = useAppSelector((state) => state.ui.timezone);

  const queryCve = searchParams.get('cve');
  const locationCve = readCveIdFromLocation();
  const effectiveCveId = decodeURIComponent(
    queryCve || locationCve || initialCveId || '',
  ).trim();

  const [dossier, setDossier] = useState<CVEDossier | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [copiedCve, setCopiedCve] = useState(false);

  const fetchDossier = useCallback(async () => {
    if (!effectiveCveId) {
      setNotFound(true);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    setNotFound(false);

    try {
      const res = await apiClient.vulnerabilities.getDossier(
        effectiveCveId,
        activeTeamId ?? undefined,
      );
      if (!res.dossier || !res.dossier.vulnerability) {
        setDossier(null);
        setNotFound(true);
      } else {
        setDossier(res.dossier);
      }
    } catch (err) {
      if (err instanceof ApiError && err.isNotFound) {
        setNotFound(true);
        setDossier(null);
      } else {
        setError(
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
        );
      }
    } finally {
      setLoading(false);
    }
  }, [effectiveCveId, activeTeamId, t]);

  useEffect(() => {
    void fetchDossier();
  }, [fetchDossier]);

  const handleCopyCve = async () => {
    if (!effectiveCveId) return;
    try {
      await navigator.clipboard.writeText(effectiveCveId);
      setCopiedCve(true);
      setTimeout(() => setCopiedCve(false), 1500);
    } catch {
      // Ignore clipboard failures.
    }
  };

  const handleTriageUpdated = (update: {
    triageRecord?: TriageRecord;
    triageNote?: TriageNote;
  }) => {
    setDossier((prev) => {
      if (!prev) return prev;
      const nextNotes = update.triageNote
        ? prev.triageNotes.some((n) => n.id === update.triageNote?.id)
          ? prev.triageNotes
          : [...prev.triageNotes, update.triageNote]
        : prev.triageNotes;
      return {
        ...prev,
        triageRecord: update.triageRecord ?? prev.triageRecord,
        triageNotes: nextNotes,
      };
    });
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.vulnerabilities.backToExplorer')}</span>
        </Link>
        <LoadingPanel rows={8} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-4">
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.vulnerabilities.backToExplorer')}</span>
        </Link>
        <ErrorPanel message={error} onRetry={() => void fetchDossier()} />
      </div>
    );
  }

  if (notFound || !dossier || !dossier.vulnerability) {
    return (
      <div className="space-y-4">
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.vulnerabilities.backToExplorer')}</span>
        </Link>
        <EmptyPanel
          title={t('views.vulnerabilities.dossierNotFound')}
          description={effectiveCveId}
        />
      </div>
    );
  }

  const vuln = dossier.vulnerability;
  const kevSignal = dossier.kevSignal ?? vuln.kevSignal;
  const isKev = Boolean(vuln.isKev || kevSignal?.isKev);
  const epssScore = dossier.epssScore ?? vuln.epssScore;
  const epssPercentile = formatEpssPercentile(
    dossier.epssPercentile ?? vuln.epssPercentile,
  );
  const safeReferences = (dossier.references ?? []).filter((ref) =>
    isSafeHttpUrl(ref.url),
  );

  return (
    <div className="space-y-6">
      {/* Breadcrumb */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.vulnerabilities.backToExplorer')}</span>
        </Link>
        <div className="flex items-center gap-2 text-[11px] text-slate-400">
          <span>
            {t('common.publishedAt')}:{' '}
            <time dateTime={vuln.publishedAt || ''} className="font-mono text-slate-300">
              {formatTimestamp(vuln.publishedAt, timezone, locale)}
            </time>
          </span>
          {vuln.modifiedAt && (
            <>
              <span className="text-slate-700">·</span>
              <span>
                {t('common.updatedAt')}:{' '}
                <time dateTime={vuln.modifiedAt} className="font-mono text-slate-300">
                  {formatTimestamp(vuln.modifiedAt, timezone, locale)}
                </time>
              </span>
            </>
          )}
        </div>
      </div>

      {/* Hero Header */}
      <header className="rounded-lg border border-slate-800 bg-slate-900/75 p-5">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-semibold tracking-wide text-cyan-300 uppercase">
                {t('common.dossier')}
              </span>
              {isKev && (
                <KEVBadge ransomware={kevSignal?.knownRansomwareCampaignUse} />
              )}
              {epssScore !== undefined && (
                <span className="inline-flex items-center gap-1 rounded-md border border-violet-500/40 bg-violet-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-violet-200">
                  <TrendingUp className="h-3 w-3 text-violet-300" aria-hidden="true" />
                  <span>
                    {t('views.vulnerabilities.epssScore')}{' '}
                    {formatEpssPercent(epssScore)}
                  </span>
                  {epssPercentile && (
                    <span className="text-violet-300/80">
                      ({t('views.vulnerabilities.epssPercentile', { percentile: epssPercentile })})
                    </span>
                  )}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-mono text-2xl font-bold tracking-tight text-slate-100">
                {vuln.cveId}
              </h1>
              <button
                type="button"
                onClick={() => void handleCopyCve()}
                aria-label={t('common.copy')}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800"
              >
                {copiedCve ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                    <span>{t('common.copied')}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" aria-hidden="true" />
                    <span>{t('common.copy')}</span>
                  </>
                )}
              </button>
            </div>

            {vuln.title && vuln.title !== vuln.cveId && (
              <p className="text-base font-medium text-slate-200">{vuln.title}</p>
            )}

            {vuln.summary && (
              <p className="text-sm leading-relaxed text-slate-300">
                {vuln.summary}
              </p>
            )}

            {/* CWE Tags & Regions */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {vuln.regions?.map((r) => (
                <RegionBadge key={r} region={r} />
              ))}
              {vuln.cwes?.map((cwe) => (
                <span
                  key={cwe}
                  className="rounded border border-slate-700 bg-slate-950/90 px-2 py-0.5 font-mono text-[11px] text-slate-300"
                >
                  {cwe}
                </span>
              ))}
            </div>
          </div>

          {/* Canonical Score Card */}
          <div className="w-full shrink-0 rounded-lg border border-cyan-500/35 bg-slate-950/85 p-4 lg:w-72">
            <div className="flex items-center justify-between text-[11px] font-semibold tracking-wider text-cyan-300 uppercase">
              <span>{t('common.canonicalScore')}</span>
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            </div>

            <div className="mt-3 flex items-baseline justify-between gap-2">
              <SeverityBadge severity={vuln.canonicalSeverity} size="md" />
              <span className="font-mono text-3xl font-bold text-slate-100">
                {formatCvssScore(vuln.canonicalCvssScore)}
              </span>
            </div>

            {vuln.canonicalScoreSourceSlug && (
              <p className="mt-2.5 text-xs text-slate-300">
                {t('views.vulnerabilities.winningSource', {
                  source: vuln.canonicalScoreSourceSlug,
                })}
              </p>
            )}

            {vuln.canonicalCvssVector && (
              <code className="mt-2 block break-all rounded bg-slate-900 px-2 py-1 font-mono text-[10px] text-slate-400">
                {vuln.canonicalCvssVector}
              </code>
            )}
          </div>
        </div>

        {/* CISA KEV Alert Banner */}
        {isKev && (
          <div
            role="region"
            aria-label={t('views.vulnerabilities.kevBannerTitle')}
            className="mt-5 rounded-lg border border-red-500/50 bg-red-950/35 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-red-200">
                <Flame className="h-4 w-4 text-red-400" aria-hidden="true" />
                <span>{t('views.vulnerabilities.kevBannerTitle')}</span>
              </div>
              <span
                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                  kevSignal?.knownRansomwareCampaignUse
                    ? 'border-amber-400/60 bg-amber-500/20 text-amber-200'
                    : 'border-red-500/35 bg-red-500/10 text-red-200/80'
                }`}
              >
                {kevSignal?.knownRansomwareCampaignUse
                  ? t('views.vulnerabilities.kevRansomwareYes')
                  : t('views.vulnerabilities.kevRansomwareNo')}
              </span>
            </div>

            <div className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-red-100/90">
              {kevSignal?.dateAdded && (
                <span>
                  {t('views.vulnerabilities.kevDateAdded', {
                    date: formatTimestamp(kevSignal.dateAdded, timezone, locale, {
                      dateOnly: true,
                    }),
                  })}
                </span>
              )}
              {kevSignal?.dueDate && (
                <span className="font-semibold text-amber-200">
                  {t('views.vulnerabilities.kevDueDate', {
                    date: formatTimestamp(kevSignal.dueDate, timezone, locale, {
                      dateOnly: true,
                    }),
                  })}
                </span>
              )}
            </div>

            {kevSignal?.requiredAction && (
              <p className="mt-2 text-xs text-red-100/90">
                <strong className="font-semibold text-red-200">
                  {t('views.vulnerabilities.kevRequiredAction')}:{' '}
                </strong>
                {kevSignal.requiredAction}
              </p>
            )}
            {kevSignal?.notes && (
              <p className="mt-1 text-xs text-red-200/75">{kevSignal.notes}</p>
            )}
          </div>
        )}
      </header>

      {/* Main Content + Right Team Triage Rail */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-8">
          {/* Per-Source Score Matrix */}
          <ScoreMatrixTable entries={dossier.scoreMatrix ?? []} timezone={timezone} />

          {/* Chronological Multi-Region/Vendor Timeline */}
          <AdvisoryTimeline advisories={dossier.advisories ?? []} timezone={timezone} />

          {/* Merged Affected Packages */}
          <section
            aria-labelledby="affected-packages-heading"
            className="space-y-3"
          >
            <div className="flex items-center gap-2">
              <Package className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2
                id="affected-packages-heading"
                className="text-sm font-semibold text-slate-100"
              >
                {t('views.vulnerabilities.affectedPackages')}
              </h2>
              <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                {dossier.affectedPackages?.length ?? 0}
              </span>
            </div>
            <AffectedPackagesTable packages={dossier.affectedPackages ?? []} />
          </section>

          {/* Merged References */}
          <section
            aria-labelledby="references-heading"
            className="rounded-lg border border-slate-800 bg-slate-900/60"
          >
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2">
                <Link2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <h2
                  id="references-heading"
                  className="text-sm font-semibold text-slate-100"
                >
                  {t('views.vulnerabilities.references')}
                </h2>
              </div>
              <span className="font-mono text-[11px] text-slate-400">
                {safeReferences.length}
              </span>
            </div>

            {safeReferences.length === 0 ? (
              <p className="px-4 py-6 text-center text-xs text-slate-400">
                {t('views.vulnerabilities.noReferences')}
              </p>
            ) : (
              <ul className="divide-y divide-slate-800/80">
                {safeReferences.map((ref, idx) => (
                  <li
                    key={ref.id || `${ref.url}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs hover:bg-slate-800/30"
                  >
                    <a
                      href={ref.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-w-0 items-center gap-1.5 break-all text-cyan-400 hover:text-cyan-300 hover:underline"
                    >
                      <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>{ref.url}</span>
                    </a>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {ref.source && (
                        <span className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          {ref.source}
                        </span>
                      )}
                      {ref.tags?.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        {/* Inline Team Exposure & Triage Panel */}
        <div className="xl:col-span-4">
          <TriagePanel
            vulnerabilityId={vuln.id || vuln.cveId}
            teamId={activeTeamId}
            teamSlug={activeTeamSlug}
            teamName={activeTeamName}
            exposures={dossier.exposures ?? []}
            triageRecord={dossier.triageRecord}
            triageNotes={dossier.triageNotes ?? []}
            timezone={timezone}
            onTriageUpdated={handleTriageUpdated}
          />
        </div>
      </div>
    </div>
  );
}

export default CveDossierView;
