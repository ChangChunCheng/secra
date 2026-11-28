'use client';

import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  ExternalLink,
  FileText,
  Filter,
  RotateCcw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import {
  ReviewStatus,
  Severity,
  type PageResponse,
} from '@/lib/gen/v2/common';
import type { Source } from '@/lib/gen/v2/source';
import { useAppSelector } from '@/lib/store';
import { AdvisoryDetailContent } from './AdvisoryDetailContent';
import {
  PreCveBadge,
  RegionBadge,
  ReviewStatusBadge,
  SeverityBadge,
} from './Badges';
import {
  ALL_SEVERITY_OPTIONS,
  formatTimestamp,
  getRegionTranslationKey,
  getReviewStatusTranslationKey,
  getSeverityTranslationKey,
  REGION_OPTIONS,
  REVIEW_STATUS_OPTIONS,
} from './format';
import { Pagination } from './Pagination';
import { EmptyPanel, ErrorPanel, LoadingPanel } from './StatePanels';

const PAGE_SIZE = 20;

type AdvisoryTab = 'all' | 'pre-cve';

export function AdvisoryExplorerView() {
  const { t, locale } = useI18n();
  const searchParams = useSearchParams();
  const timezone = useAppSelector((state) => state.ui.timezone);
  const urlSearchKey = searchParams.toString();

  const [tab, setTab] = useState<AdvisoryTab>(() =>
    searchParams.get('tab') === 'pre-cve' ? 'pre-cve' : 'all',
  );
  const [queryInput, setQueryInput] = useState(() => searchParams.get('q') ?? '');
  const [appliedQuery, setAppliedQuery] = useState(
    () => searchParams.get('q') ?? '',
  );
  const [region, setRegion] = useState(
    () => (searchParams.get('region') ?? '').toUpperCase(),
  );
  const [sourceSlug, setSourceSlug] = useState(
    () => searchParams.get('source') ?? '',
  );
  const [severity, setSeverity] = useState<Severity | ''>(
    () => (searchParams.get('severity') as Severity) || '',
  );
  const [reviewStatus, setReviewStatus] = useState<ReviewStatus | ''>(
    () => (searchParams.get('reviewStatus') as ReviewStatus) || '',
  );
  const [page, setPage] = useState(1);

  const [sources, setSources] = useState<Source[]>([]);
  const [items, setItems] = useState<Advisory[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Slide-over detail drawer state
  const [selectedAdvisory, setSelectedAdvisory] = useState<Advisory | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(urlSearchKey);
    setTab(params.get('tab') === 'pre-cve' ? 'pre-cve' : 'all');
    const nextQ = params.get('q') ?? '';
    setQueryInput(nextQ);
    setAppliedQuery(nextQ);
    setRegion((params.get('region') ?? '').toUpperCase());
    setSourceSlug(params.get('source') ?? '');
    setSeverity((params.get('severity') as Severity) || '');
    setReviewStatus((params.get('reviewStatus') as ReviewStatus) || '');
    setPage(1);
  }, [urlSearchKey]);

  useEffect(() => {
    let active = true;
    apiClient.sources
      .list({ page: { page: 1, pageSize: 100 } })
      .then((res) => {
        if (active) {
          setSources(res.sources ?? []);
        }
      })
      .catch(() => {
        // Non-blocking
      });
    return () => {
      active = false;
    };
  }, []);

  const fetchAdvisories = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.advisories.list({
        query: appliedQuery.trim() || undefined,
        region: region || undefined,
        sourceSlug: sourceSlug || undefined,
        severity: severity || undefined,
        reviewStatus: reviewStatus || undefined,
        hasCve: tab === 'pre-cve' ? false : undefined,
        page: { page, pageSize: PAGE_SIZE },
      });
      setItems(res.advisories ?? []);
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
  }, [appliedQuery, region, sourceSlug, severity, reviewStatus, tab, page, t]);

  useEffect(() => {
    void fetchAdvisories();
  }, [fetchAdvisories]);

  const handleOpenDrawer = async (adv: Advisory) => {
    setSelectedAdvisory(adv);
    if (!adv.contentMarkdown) {
      setDetailLoading(true);
      try {
        const res = await apiClient.advisories.get(adv.id);
        if (res.advisory) {
          setSelectedAdvisory(res.advisory);
        }
      } catch {
        // Keep the list preview data if detail fetch fails.
      } finally {
        setDetailLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!selectedAdvisory) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSelectedAdvisory(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedAdvisory]);

  const handleSearchSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPage(1);
    setAppliedQuery(queryInput);
  };

  const handleClearFilters = () => {
    setQueryInput('');
    setAppliedQuery('');
    setRegion('');
    setSourceSlug('');
    setSeverity('');
    setReviewStatus('');
    setPage(1);
  };

  const activeFilterCount = useMemo(() => {
    let count = 0;
    if (appliedQuery.trim()) count += 1;
    if (region) count += 1;
    if (sourceSlug) count += 1;
    if (severity) count += 1;
    if (reviewStatus) count += 1;
    return count;
  }, [appliedQuery, region, sourceSlug, severity, reviewStatus]);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            {t('views.advisories.title')}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {t('views.advisories.subtitle')}
          </p>
        </div>

        {activeFilterCount > 0 && (
          <button
            type="button"
            onClick={handleClearFilters}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('common.clearFilters')}</span>
            <span className="rounded-full bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
              {activeFilterCount}
            </span>
          </button>
        )}
      </header>

      {/* Dedicated All Advisories vs Pre-CVE Advisories Tab Toggle */}
      <div
        role="tablist"
        aria-label={t('views.advisories.title')}
        className="inline-flex rounded-lg border border-slate-800 bg-slate-900/80 p-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'all'}
          onClick={() => {
            setTab('all');
            setPage(1);
          }}
          className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-semibold transition-colors ${
            tab === 'all'
              ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileText className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.advisories.allTab')}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={tab === 'pre-cve'}
          onClick={() => {
            setTab('pre-cve');
            setPage(1);
          }}
          className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-semibold transition-colors ${
            tab === 'pre-cve'
              ? 'bg-fuchsia-500/20 text-fuchsia-200 ring-1 ring-fuchsia-500/45'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.advisories.preCveTab')}</span>
        </button>
      </div>

      {/* Filters */}
      <form
        onSubmit={handleSearchSubmit}
        className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/65 p-4"
      >
        <div className="flex flex-col gap-2.5 sm:flex-row">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder={t('views.advisories.searchPlaceholder')}
              aria-label={t('common.search')}
              className="w-full rounded-md border border-slate-700 bg-slate-950 py-2 pr-3 pl-9 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-cyan-500/80"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25"
          >
            <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('common.search')}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <label className="block">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              {t('views.advisories.regionFilter')}
            </span>
            <select
              aria-label={t('views.advisories.regionFilter')}
              value={region}
              onChange={(e) => {
                setPage(1);
                setRegion(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 outline-none focus:border-cyan-500/80"
            >
              <option value="">{t('common.all')}</option>
              {REGION_OPTIONS.map((code) => {
                const key = getRegionTranslationKey(code);
                return (
                  <option key={code} value={code}>
                    {key ? t(key) : code}
                  </option>
                );
              })}
            </select>
          </label>

          <label className="block">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              {t('views.advisories.sourceFilter')}
            </span>
            <select
              aria-label={t('views.advisories.sourceFilter')}
              value={sourceSlug}
              onChange={(e) => {
                setPage(1);
                setSourceSlug(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 outline-none focus:border-cyan-500/80"
            >
              <option value="">{t('common.all')}</option>
              {sources.map((src) => (
                <option key={src.id || src.slug} value={src.slug}>
                  {src.name} ({src.slug})
                </option>
              ))}
            </select>
          </label>

          <label className="block">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              {t('views.advisories.severityFilter')}
            </span>
            <select
              aria-label={t('views.advisories.severityFilter')}
              value={severity}
              onChange={(e) => {
                setPage(1);
                setSeverity(e.target.value as Severity | '');
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 outline-none focus:border-cyan-500/80"
            >
              <option value="">{t('common.all')}</option>
              {ALL_SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>
                  {t(getSeverityTranslationKey(sev))}
                </option>
              ))}
            </select>
          </label>

          <label className="block">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              {t('views.advisories.reviewStatusFilter')}
            </span>
            <select
              aria-label={t('views.advisories.reviewStatusFilter')}
              value={reviewStatus}
              onChange={(e) => {
                setPage(1);
                setReviewStatus(e.target.value as ReviewStatus | '');
              }}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 outline-none focus:border-cyan-500/80"
            >
              <option value="">{t('common.all')}</option>
              {REVIEW_STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {t(getReviewStatusTranslationKey(st))}
                </option>
              ))}
            </select>
          </label>
        </div>
      </form>

      {/* Advisory List */}
      {error && <ErrorPanel message={error} onRetry={() => void fetchAdvisories()} />}

      {loading ? (
        <LoadingPanel rows={8} />
      ) : items.length === 0 ? (
        <EmptyPanel
          action={
            activeFilterCount > 0 ? (
              <button
                type="button"
                onClick={handleClearFilters}
                className="rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                {t('common.clearFilters')}
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
              <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                <tr>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colAdvisory')}
                  </th>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colRegionSource')}
                  </th>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colSeverity')}
                  </th>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colLinkedCves')}
                  </th>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colReviewStatus')}
                  </th>
                  <th scope="col" className="px-4 py-3">
                    {t('views.advisories.colPublished')}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {items.map((adv) => {
                  const isPreCve = !adv.cveIds || adv.cveIds.length === 0;
                  return (
                    <tr
                      key={adv.id}
                      className="transition-colors hover:bg-slate-800/35"
                    >
                      <td className="max-w-md px-4 py-3 align-top">
                        <button
                          type="button"
                          onClick={() => void handleOpenDrawer(adv)}
                          className="text-left font-medium text-slate-100 transition-colors hover:text-cyan-300"
                        >
                          {adv.title}
                        </button>
                        {adv.externalId && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                            {adv.externalId}
                          </div>
                        )}
                        {adv.summary && (
                          <p className="mt-1 line-clamp-2 text-[11px] text-slate-400">
                            {adv.summary}
                          </p>
                        )}
                      </td>

                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <div className="flex flex-col items-start gap-1">
                          <RegionBadge region={adv.region} showCodeOnly />
                          <span className="font-mono text-[11px] text-slate-300">
                            {adv.sourceSlug || adv.sourceName}
                          </span>
                        </div>
                      </td>

                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                      </td>

                      <td className="px-4 py-3 align-top">
                        {isPreCve ? (
                          <PreCveBadge />
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {adv.cveIds.slice(0, 3).map((cveId) => (
                              <Link
                                key={cveId}
                                href={`/vulnerabilities/${encodeURIComponent(cveId)}`}
                                className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                              >
                                {cveId}
                              </Link>
                            ))}
                            {adv.cveIds.length > 3 && (
                              <span className="font-mono text-[10px] text-slate-400">
                                +{adv.cveIds.length - 3}
                              </span>
                            )}
                          </div>
                        )}
                      </td>

                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <ReviewStatusBadge status={adv.reviewStatus} />
                      </td>

                      <td className="px-4 py-3 align-top font-mono text-[11px] whitespace-nowrap text-slate-400">
                        <time dateTime={adv.publishedAt || adv.createdAt || ''}>
                          {formatTimestamp(
                            adv.publishedAt || adv.createdAt,
                            timezone,
                            locale,
                          )}
                        </time>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <Pagination
            page={page}
            pageInfo={pageInfo}
            onPageChange={(next) => setPage(next)}
            disabled={loading}
          />
        </div>
      )}

      {/* Slide-Over Advisory Detail Drawer */}
      {selectedAdvisory && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={t('views.advisories.detailTitle')}
          className="fixed inset-0 z-50 flex justify-end"
        >
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => setSelectedAdvisory(null)}
            aria-hidden="true"
          />
          <div className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl">
            <div className="flex items-center justify-between gap-3 border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-slate-100">
                  {t('views.advisories.detailTitle')}
                </span>
                <Link
                  href={`/advisories/detail?id=${encodeURIComponent(selectedAdvisory.id)}`}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-cyan-300 transition-colors hover:bg-slate-700"
                >
                  <span>{t('views.advisories.openFullDetail')}</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAdvisory(null)}
                aria-label={t('common.close')}
                className="rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5">
              {detailLoading ? (
                <LoadingPanel rows={5} />
              ) : (
                <AdvisoryDetailContent
                  advisory={selectedAdvisory}
                  timezone={timezone}
                  compact
                />
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default AdvisoryExplorerView;
