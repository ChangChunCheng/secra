'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertOctagon,
  HelpCircle,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  KEVBadge,
  MatchConfidenceBadge,
  PreCveBadge,
  SeverityBadge,
  TriageStatusBadge,
} from '@/components/intel/Badges';
import {
  ALL_SEVERITY_OPTIONS,
  formatTimestamp,
  getSeverityTranslationKey,
  getTriageStatusTranslationKey,
  TRIAGE_STATUS_OPTIONS,
} from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Exposure } from '@/lib/gen/v2/asset';
import {
  MatchConfidence,
  Severity,
  TriageStatus,
  type PageResponse,
} from '@/lib/gen/v2/common';

type ConfidenceFilter =
  | 'ALL'
  | MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED
  | MatchConfidence.MATCH_CONFIDENCE_POTENTIAL;

export interface TeamExposuresPanelProps {
  teamId: string;
  timezone: string;
  refreshSignal?: number;
}

export function TeamExposuresPanel({
  teamId,
  timezone,
  refreshSignal = 0,
}: TeamExposuresPanelProps) {
  const { t, locale } = useI18n();

  const [confidenceFilter, setConfidenceFilter] =
    useState<ConfidenceFilter>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [triageFilter, setTriageFilter] = useState<TriageStatus | ''>('');
  const [kevOnly, setKevOnly] = useState(false);
  const [page, setPage] = useState(1);

  const [exposures, setExposures] = useState<Exposure[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadExposures = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.assets.listExposures({
        teamId,
        matchConfidence:
          confidenceFilter === 'ALL' ? undefined : confidenceFilter,
        severity: severityFilter || undefined,
        triageStatus: triageFilter || undefined,
        isKev: kevOnly ? true : undefined,
        page: { page, pageSize: 25 },
      });
      setExposures(res.exposures ?? []);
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
  }, [
    teamId,
    confidenceFilter,
    severityFilter,
    triageFilter,
    kevOnly,
    page,
    t,
  ]);

  useEffect(() => {
    void loadExposures();
  }, [loadExposures, refreshSignal]);

  const confirmedExposures = exposures.filter(
    (e) =>
      e.matchConfidence ===
      MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
  );
  const potentialExposures = exposures.filter(
    (e) =>
      e.matchConfidence !==
      MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
  );

  const renderExposureTable = (rows: Exposure[], testId: string) => (
    <div
      data-testid={testId}
      className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
        <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
          <tr>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureVuln')}
            </th>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureAsset')}
            </th>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureSeverity')}
            </th>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureConfidence')}
            </th>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureTriage')}
            </th>
            <th scope="col" className="px-4 py-2.5">
              {t('views.teamAssets.colExposureDetected')}
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {rows.map((exp) => (
            <tr
              key={exp.id}
              className="transition-colors hover:bg-slate-800/40"
            >
              <td className="px-4 py-3">
                {exp.cveId ? (
                  <div className="space-y-0.5">
                    <Link
                      href={`/vulnerabilities/${encodeURIComponent(exp.cveId)}`}
                      className="font-mono font-semibold text-cyan-300 hover:text-cyan-200 hover:underline"
                    >
                      {exp.cveId}
                    </Link>
                    {exp.advisoryTitle && (
                      <p className="max-w-xs truncate text-[11px] text-slate-400">
                        {exp.advisoryTitle}
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="space-y-1">
                    <PreCveBadge />
                    {exp.advisoryId ? (
                      <Link
                        href={`/advisories/detail?id=${encodeURIComponent(exp.advisoryId)}`}
                        className="block max-w-xs truncate font-medium text-cyan-300 hover:underline"
                      >
                        {exp.advisoryTitle || exp.advisoryId}
                      </Link>
                    ) : (
                      <span className="block text-slate-300">
                        {exp.advisoryTitle || '—'}
                      </span>
                    )}
                  </div>
                )}
              </td>

              <td className="px-4 py-3">
                <div className="font-medium text-slate-100">
                  {exp.assetName || exp.assetId}
                </div>
                {exp.assetVersion && (
                  <span className="font-mono text-[11px] text-slate-400">
                    v{exp.assetVersion}
                  </span>
                )}
              </td>

              <td className="px-4 py-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge
                    severity={exp.severity}
                    score={exp.cvssScore}
                  />
                  {exp.isKev && <KEVBadge compact />}
                </div>
              </td>

              <td className="px-4 py-3">
                <div className="space-y-1">
                  <MatchConfidenceBadge confidence={exp.matchConfidence} />
                  {exp.matchedReason && (
                    <p
                      title={exp.matchedReason}
                      className="max-w-xs truncate text-[11px] text-slate-400"
                    >
                      {exp.matchedReason}
                    </p>
                  )}
                </div>
              </td>

              <td className="px-4 py-3">
                <TriageStatusBadge status={exp.triageStatus} />
              </td>

              <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400">
                {formatTimestamp(
                  exp.firstDetectedAt || exp.lastEvaluatedAt,
                  timezone,
                  locale,
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="space-y-5">
      {/* Match Confidence Filter Pills & Secondary Filters */}
      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            role="tablist"
            aria-label={t('common.matchConfidence')}
            className="flex flex-wrap items-center gap-1.5"
          >
            {(
              [
                {
                  id: 'ALL',
                  label: t('views.teamAssets.allExposuresTab'),
                  count: exposures.length,
                  accent: 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200',
                },
                {
                  id: MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
                  label: t('views.teamAssets.confirmedTab'),
                  count: confirmedExposures.length,
                  accent: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
                },
                {
                  id: MatchConfidence.MATCH_CONFIDENCE_POTENTIAL,
                  label: t('views.teamAssets.potentialTab'),
                  count: potentialExposures.length,
                  accent: 'border-amber-500/50 bg-amber-500/15 text-amber-200',
                },
              ] as const
            ).map((tab) => {
              const active = confidenceFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    setConfidenceFilter(tab.id);
                    setPage(1);
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? tab.accent
                      : 'border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="rounded-full bg-slate-950/70 px-1.5 py-0.2 font-mono text-[10px]">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => void loadExposures()}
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

        <div className="flex flex-wrap items-end gap-3 border-t border-slate-800/80 pt-3">
          <div className="min-w-[150px]">
            <label
              htmlFor="exposure-severity-filter"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              {t('views.teamAssets.severityFilter')}
            </label>
            <select
              id="exposure-severity-filter"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as Severity | '');
                setPage(1);
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">{t('common.all')}</option>
              {ALL_SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>
                  {t(getSeverityTranslationKey(sev))}
                </option>
              ))}
            </select>
          </div>

          <div className="min-w-[150px]">
            <label
              htmlFor="exposure-triage-filter"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              {t('views.teamAssets.triageFilter')}
            </label>
            <select
              id="exposure-triage-filter"
              value={triageFilter}
              onChange={(e) => {
                setTriageFilter(e.target.value as TriageStatus | '');
                setPage(1);
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">{t('common.all')}</option>
              {TRIAGE_STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {t(getTriageStatusTranslationKey(st))}
                </option>
              ))}
            </select>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                setKevOnly(e.target.checked);
                setPage(1);
              }}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-red-500"
            />
            <span>{t('views.teamAssets.kevOnlyFilter')}</span>
          </label>
        </div>
      </div>

      {/* Exposure Results */}
      {loading ? (
        <LoadingPanel rows={5} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void loadExposures()} />
      ) : exposures.length === 0 ? (
        <EmptyPanel
          title={t('views.teamAssets.emptyExposuresTitle')}
          description={t('views.teamAssets.emptyExposuresDesc')}
        />
      ) : confidenceFilter === 'ALL' ? (
        <div className="space-y-6">
          {/* Confirmed Affected Group (Prominent) */}
          {confirmedExposures.length > 0 && (
            <section
              aria-labelledby="confirmed-exposures-heading"
              data-testid="confirmed-exposures-group"
              className="space-y-2.5 rounded-lg border border-rose-500/40 bg-rose-950/15 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2
                    id="confirmed-exposures-heading"
                    className="flex items-center gap-2 text-sm font-semibold text-rose-200"
                  >
                    <AlertOctagon
                      className="h-4 w-4 text-rose-400"
                      aria-hidden="true"
                    />
                    <span>{t('views.teamAssets.confirmedSectionTitle')}</span>
                    <span className="rounded-full bg-rose-500/25 px-2 py-0.5 font-mono text-[10px] text-rose-100">
                      {confirmedExposures.length}
                    </span>
                  </h2>
                  <p className="mt-0.5 text-[11px] text-rose-200/75">
                    {t('views.teamAssets.confirmedSectionDesc')}
                  </p>
                </div>
              </div>
              {renderExposureTable(
                confirmedExposures,
                'confirmed-exposures-table',
              )}
            </section>
          )}

          {/* Potential Exposures Group */}
          {potentialExposures.length > 0 && (
            <section
              aria-labelledby="potential-exposures-heading"
              data-testid="potential-exposures-group"
              className="space-y-2.5 rounded-lg border border-amber-500/35 bg-amber-950/10 p-4"
            >
              <div>
                <h2
                  id="potential-exposures-heading"
                  className="flex items-center gap-2 text-sm font-semibold text-amber-200"
                >
                  <HelpCircle
                    className="h-4 w-4 text-amber-400"
                    aria-hidden="true"
                  />
                  <span>{t('views.teamAssets.potentialSectionTitle')}</span>
                  <span className="rounded-full bg-amber-500/20 px-2 py-0.5 font-mono text-[10px] text-amber-100">
                    {potentialExposures.length}
                  </span>
                </h2>
                <p className="mt-0.5 text-[11px] text-amber-200/75">
                  {t('views.teamAssets.potentialSectionDesc')}
                </p>
              </div>
              {renderExposureTable(
                potentialExposures,
                'potential-exposures-table',
              )}
            </section>
          )}
        </div>
      ) : (
        <section className="space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
            <ShieldAlert className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <span>
              {confidenceFilter ===
              MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED
                ? t('views.teamAssets.confirmedSectionTitle')
                : t('views.teamAssets.potentialSectionTitle')}
            </span>
          </div>
          {renderExposureTable(exposures, 'filtered-exposures-table')}
        </section>
      )}

      {pageInfo && exposures.length > 0 && (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
          <Pagination
            page={page}
            pageInfo={pageInfo}
            onPageChange={setPage}
            disabled={loading}
          />
        </div>
      )}
    </div>
  );
}

export default TeamExposuresPanel;
