'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Info,
  Package,
  RefreshCw,
  Upload,
  User as UserIcon,
  XCircle,
} from 'lucide-react';
import { AffectedPackagesTable } from '@/components/intel/AffectedPackagesTable';
import {
  PreCveBadge,
  RegionBadge,
  ReviewStatusBadge,
  SeverityBadge,
} from '@/components/intel/Badges';
import {
  ALL_SEVERITY_OPTIONS,
  formatTimestamp,
  getRegionTranslationKey,
  getSeverityTranslationKey,
  isSafeHttpUrl,
  parseCount,
  REGION_OPTIONS,
} from '@/components/intel/format';
import { MarkdownBlock } from '@/components/intel/MarkdownBlock';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { OrgRole, Severity, type PageResponse } from '@/lib/gen/v2/common';
import { useAppSelector } from '@/lib/store';

interface ReviewDecisionState {
  advisory: Advisory;
  approve: boolean;
  note: string;
}

export function ReviewQueueView() {
  const { t, locale } = useI18n();
  const user = useAppSelector((state) => state.auth.user);
  const timezone = useAppSelector((state) => state.ui.timezone);

  const canReview =
    user?.orgRole === OrgRole.ORG_ROLE_ADMIN ||
    user?.orgRole === OrgRole.ORG_ROLE_ANALYST;

  const [regionFilter, setRegionFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [page, setPage] = useState(1);

  const [items, setItems] = useState<Advisory[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [decision, setDecision] = useState<ReviewDecisionState | null>(null);
  const [submittingReview, setSubmittingReview] = useState(false);
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.advisories.listReviewQueue({
        region: regionFilter || undefined,
        severity: severityFilter || undefined,
        page: { page, pageSize: 20 },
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
  }, [regionFilter, severityFilter, page, t]);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const openDecisionModal = (advisory: Advisory, approve: boolean) => {
    setFeedback(null);
    setDecision({ advisory, approve, note: '' });
  };

  const handleConfirmDecision = async () => {
    if (!decision) {
      return;
    }
    setSubmittingReview(true);
    setFeedback(null);
    try {
      await apiClient.advisories.review({
        id: decision.advisory.id,
        approve: decision.approve,
        reason: decision.note.trim(),
      });
      const title = decision.advisory.title;
      const approve = decision.approve;
      setDecision(null);
      setFeedback({
        type: 'success',
        message: approve
          ? t('views.reviewQueue.approvedSuccess', { title })
          : t('views.reviewQueue.rejectedSuccess', { title }),
      });
      await loadQueue();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setSubmittingReview(false);
    }
  };

  const pendingTotal = pageInfo
    ? parseCount(pageInfo.totalCount)
    : items.length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-bold tracking-tight text-slate-100">
              {t('views.reviewQueue.title')}
            </h1>
            <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-amber-200">
              {t('views.reviewQueue.pendingCount', { count: pendingTotal })}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            {t('views.reviewQueue.subtitle')}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Link
            href="/advisories/submit"
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-500/25"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('views.reviewQueue.openSubmitForm')}</span>
          </Link>
          <button
            type="button"
            onClick={() => void loadQueue()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{t('common.refresh')}</span>
          </button>
        </div>
      </header>

      {/* Read-Only Banner for Member role */}
      {!canReview && (
        <div
          role="note"
          data-testid="review-readonly-banner"
          className="flex items-start gap-3 rounded-lg border border-sky-500/40 bg-sky-950/30 p-4 text-xs text-sky-100"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          <div>
            <p className="font-semibold">
              {t('views.reviewQueue.readOnlyBannerTitle')}
            </p>
            <p className="mt-0.5 opacity-90">
              {t('views.reviewQueue.readOnlyBannerDesc')}
            </p>
          </div>
        </div>
      )}

      {/* Action Feedback Banner */}
      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/45 bg-emerald-950/30 text-emerald-100'
              : 'border-rose-500/45 bg-rose-950/30 text-rose-100'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.type === 'success' ? (
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-emerald-400"
                aria-hidden="true"
              />
            ) : (
              <XCircle
                className="h-4 w-4 shrink-0 text-rose-400"
                aria-hidden="true"
              />
            )}
            <span>{feedback.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-[11px] opacity-80 hover:opacity-100"
          >
            {t('common.close')}
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4">
        <div className="min-w-[160px]">
          <label
            htmlFor="review-region-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.reviewQueue.regionFilter')}
          </label>
          <select
            id="review-region-filter"
            value={regionFilter}
            onChange={(e) => {
              setRegionFilter(e.target.value);
              setPage(1);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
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
        </div>

        <div className="min-w-[160px]">
          <label
            htmlFor="review-severity-filter"
            className="mb-1 block text-[11px] font-medium text-slate-400"
          >
            {t('views.reviewQueue.severityFilter')}
          </label>
          <select
            id="review-severity-filter"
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

        {(regionFilter || severityFilter) && (
          <button
            type="button"
            onClick={() => {
              setRegionFilter('');
              setSeverityFilter('');
              setPage(1);
            }}
            className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {t('common.clearFilters')}
          </button>
        )}
      </div>

      {/* Queue List */}
      {loading ? (
        <LoadingPanel rows={4} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void loadQueue()} />
      ) : items.length === 0 ? (
        <EmptyPanel
          title={t('views.reviewQueue.emptyTitle')}
          description={t('views.reviewQueue.emptyDescription')}
        />
      ) : (
        <div className="space-y-4">
          {items.map((adv) => {
            const isAgent = adv.submittedByType.toLowerCase() === 'agent';
            const submitterName =
              adv.submittedByName || adv.submittedById || t('common.unknown');
            const expanded = Boolean(expandedIds[adv.id]);
            const hasCves = (adv.cveIds?.length ?? 0) > 0;
            const pkgCount = adv.affectedPackages?.length ?? 0;

            return (
              <article
                key={adv.id}
                data-testid={`review-item-${adv.id}`}
                className="rounded-lg border border-slate-800 bg-slate-900/70 p-5"
              >
                <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                  <div className="min-w-0 flex-1 space-y-2.5">
                    {/* Badges row */}
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge
                        severity={adv.severity}
                        score={adv.cvssScore}
                      />
                      <RegionBadge region={adv.region} />
                      <ReviewStatusBadge status={adv.reviewStatus} />
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                          isAgent
                            ? 'border-violet-500/40 bg-violet-500/15 text-violet-200'
                            : 'border-slate-700 bg-slate-800 text-slate-200'
                        }`}
                      >
                        {isAgent ? (
                          <Bot className="h-3 w-3 text-violet-300" aria-hidden="true" />
                        ) : (
                          <UserIcon
                            className="h-3 w-3 text-slate-400"
                            aria-hidden="true"
                          />
                        )}
                        <span>
                          {isAgent
                            ? t('views.reviewQueue.submitterAgent')
                            : t('views.reviewQueue.submitterUser')}
                          : {submitterName}
                        </span>
                      </span>
                      {adv.externalId && (
                        <span className="font-mono text-[11px] text-slate-400">
                          {adv.externalId}
                        </span>
                      )}
                    </div>

                    {/* Title */}
                    <h2 className="text-base font-semibold text-slate-100">
                      {adv.title}
                    </h2>

                    {/* Summary */}
                    {adv.summary && (
                      <p className="text-xs leading-relaxed text-slate-300">
                        {adv.summary}
                      </p>
                    )}

                    {/* CVE IDs or Pre-CVE Badge + timestamp */}
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {hasCves ? (
                        adv.cveIds.map((cve) => (
                          <Link
                            key={cve}
                            href={`/vulnerabilities/${encodeURIComponent(cve)}`}
                            className="rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                          >
                            {cve}
                          </Link>
                        ))
                      ) : (
                        <PreCveBadge />
                      )}

                      {pkgCount > 0 && (
                        <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950/70 px-2 py-0.5 text-[11px] text-slate-300">
                          <Package className="h-3 w-3 text-cyan-400" aria-hidden="true" />
                          <span>
                            {t('views.reviewQueue.affectedPackagesCount', {
                              count: pkgCount,
                            })}
                          </span>
                        </span>
                      )}

                      <span className="text-[11px] text-slate-400">
                        {t('views.reviewQueue.submittedAt', {
                          time: formatTimestamp(
                            adv.createdAt || adv.publishedAt,
                            timezone,
                            locale,
                          ),
                        })}
                      </span>

                      {isSafeHttpUrl(adv.sourceUrl) && (
                        <a
                          href={adv.sourceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 hover:underline"
                        >
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          <span>{t('views.advisories.sourceUrl')}</span>
                        </a>
                      )}
                    </div>
                  </div>

                  {/* Analyst / Admin Review Action Buttons */}
                  {canReview && (
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => openDecisionModal(adv, true)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('views.reviewQueue.approvePublishButton')}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => openDecisionModal(adv, false)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/50 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-500/25"
                      >
                        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('views.reviewQueue.rejectButton')}</span>
                      </button>
                    </div>
                  )}
                </div>

                {/* Affected Packages Preview */}
                {pkgCount > 0 && (
                  <div className="mt-4">
                    <AffectedPackagesTable
                      packages={adv.affectedPackages}
                      compact
                    />
                  </div>
                )}

                {/* Expandable Markdown Body */}
                <div className="mt-4 border-t border-slate-800/80 pt-3">
                  <button
                    type="button"
                    onClick={() => toggleExpand(adv.id)}
                    aria-expanded={expanded}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 transition-colors hover:text-cyan-200"
                  >
                    {expanded ? (
                      <>
                        <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('views.reviewQueue.hideMarkdown')}</span>
                      </>
                    ) : (
                      <>
                        <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('views.reviewQueue.showMarkdown')}</span>
                      </>
                    )}
                  </button>

                  {expanded && (
                    <div className="mt-3 space-y-3 rounded-md border border-slate-800 bg-slate-950/70 p-4">
                      {adv.contentMarkdown ? (
                        <MarkdownBlock content={adv.contentMarkdown} />
                      ) : (
                        <p className="text-xs italic text-slate-500">
                          {t('views.reviewQueue.noMarkdownBody')}
                        </p>
                      )}
                      {adv.remediation && (
                        <div className="border-t border-slate-800 pt-3">
                          <p className="mb-1 text-[11px] font-semibold text-emerald-300 uppercase">
                            {t('views.advisories.remediation')}
                          </p>
                          <p className="text-xs text-slate-300">
                            {adv.remediation}
                          </p>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </article>
            );
          })}

          {pageInfo && (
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
      )}

      {/* Review Decision Confirmation Modal */}
      {decision && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="review-decision-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-lg rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="review-decision-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {decision.approve
                ? t('views.reviewQueue.reviewModalApproveTitle')
                : t('views.reviewQueue.reviewModalRejectTitle')}
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              {decision.approve
                ? t('views.reviewQueue.reviewModalApproveDesc')
                : t('views.reviewQueue.reviewModalRejectDesc')}
            </p>

            <div className="mt-3 rounded-md border border-slate-800 bg-slate-950/80 px-3 py-2 text-xs font-medium text-slate-200">
              {decision.advisory.title}
            </div>

            <div className="mt-4">
              <label
                htmlFor="review-decision-note"
                className="mb-1 flex items-center justify-between text-xs font-medium text-slate-200"
              >
                <span>{t('views.reviewQueue.reviewNoteLabel')}</span>
                <span className="text-[11px] font-normal text-slate-400">
                  {t('views.reviewQueue.reviewNoteOptional')}
                </span>
              </label>
              <textarea
                id="review-decision-note"
                rows={3}
                value={decision.note}
                onChange={(e) =>
                  setDecision((prev) =>
                    prev ? { ...prev, note: e.target.value } : null,
                  )
                }
                placeholder={t('views.reviewQueue.reviewNotePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={submittingReview}
                onClick={() => setDecision(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                disabled={submittingReview}
                onClick={() => void handleConfirmDecision()}
                className={`inline-flex items-center gap-1.5 rounded-md border px-3.5 py-1.5 text-xs font-semibold transition-colors disabled:opacity-50 ${
                  decision.approve
                    ? 'border-emerald-500/60 bg-emerald-500/20 text-emerald-100 hover:bg-emerald-500/30'
                    : 'border-rose-500/60 bg-rose-500/20 text-rose-100 hover:bg-rose-500/30'
                }`}
              >
                <span>
                  {submittingReview
                    ? t('views.reviewQueue.processing')
                    : decision.approve
                      ? t('views.reviewQueue.confirmApprove')
                      : t('views.reviewQueue.confirmReject')}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default ReviewQueueView;
