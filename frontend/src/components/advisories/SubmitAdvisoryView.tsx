'use client';

import { useState, type FormEvent, type KeyboardEvent } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  ExternalLink,
  FilePlus2,
  Plus,
  ShieldCheck,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import {
  PreCveBadge,
  ReviewStatusBadge,
  SeverityBadge,
} from '@/components/intel/Badges';
import {
  ALL_SEVERITY_OPTIONS,
  getRegionTranslationKey,
  getSeverityTranslationKey,
} from '@/components/intel/format';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { OrgRole, ReviewStatus, Severity } from '@/lib/gen/v2/common';
import { useAppSelector } from '@/lib/store';
import {
  AffectedPackagesEditor,
  toAffectedPackagesPayload,
  type AffectedPackageDraft,
} from './AffectedPackagesEditor';
import { MarkdownSplitEditor } from './MarkdownSplitEditor';
import {
  ReferencesEditor,
  toReferencesPayload,
  type ReferenceDraft,
} from './ReferencesEditor';

const SUBMIT_REGION_OPTIONS = ['TW', 'US', 'EU', 'JP', 'GLOBAL'] as const;

function parseCveTokens(raw: string): string[] {
  return raw
    .split(/[\s,;]+/)
    .map((token) => token.trim().toUpperCase())
    .filter((token) => token.length > 0);
}

function parseCommaList(raw: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of raw.split(',')) {
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

export function SubmitAdvisoryView() {
  const { t } = useI18n();
  const user = useAppSelector((state) => state.auth.user);

  const isTrustedRole =
    user?.orgRole === OrgRole.ORG_ROLE_ADMIN ||
    user?.orgRole === OrgRole.ORG_ROLE_ANALYST;

  const roleLabel =
    user?.orgRole === OrgRole.ORG_ROLE_ADMIN
      ? t('nav.roleAdmin')
      : user?.orgRole === OrgRole.ORG_ROLE_ANALYST
        ? t('nav.roleAnalyst')
        : t('nav.roleMember');

  const [title, setTitle] = useState('');
  const [externalId, setExternalId] = useState('');
  const [summary, setSummary] = useState('');
  const [region, setRegion] = useState<string>('TW');
  const [severity, setSeverity] = useState<Severity>(Severity.SEVERITY_HIGH);
  const [cvssScoreText, setCvssScoreText] = useState('');
  const [cvssVector, setCvssVector] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [remediation, setRemediation] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [cveIds, setCveIds] = useState<string[]>([]);
  const [cveInput, setCveInput] = useState('');
  const [contentMarkdown, setContentMarkdown] = useState('');
  const [affectedPackages, setAffectedPackages] = useState<
    AffectedPackageDraft[]
  >([]);
  const [references, setReferences] = useState<ReferenceDraft[]>([]);

  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [createdAdvisory, setCreatedAdvisory] = useState<Advisory | null>(null);

  const appendCves = (raw: string) => {
    const tokens = parseCveTokens(raw);
    if (tokens.length === 0) {
      return;
    }
    setCveIds((prev) => {
      const merged = new Set(prev);
      for (const token of tokens) {
        merged.add(token);
      }
      return Array.from(merged);
    });
    setCveInput('');
  };

  const handleCveKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      appendCves(cveInput);
    }
  };

  const handleRemoveCve = (target: string) => {
    setCveIds((prev) => prev.filter((id) => id !== target));
  };

  const resetForm = () => {
    setTitle('');
    setExternalId('');
    setSummary('');
    setRegion('TW');
    setSeverity(Severity.SEVERITY_HIGH);
    setCvssScoreText('');
    setCvssVector('');
    setSourceUrl('');
    setRemediation('');
    setTagsText('');
    setCveIds([]);
    setCveInput('');
    setContentMarkdown('');
    setAffectedPackages([]);
    setReferences([]);
    setFormError(null);
    setCreatedAdvisory(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setFormError(t('views.submitAdvisory.titleRequired'));
      return;
    }

    let cvssScore: number | undefined;
    if (cvssScoreText.trim().length > 0) {
      const parsed = Number.parseFloat(cvssScoreText.trim());
      if (Number.isNaN(parsed) || parsed < 0 || parsed > 10) {
        setFormError(t('views.submitAdvisory.cvssScoreInvalid'));
        return;
      }
      cvssScore = parsed;
    }

    const pendingCves = parseCveTokens(cveInput);
    const mergedCveIds = Array.from(new Set([...cveIds, ...pendingCves]));
    if (pendingCves.length > 0) {
      setCveIds(mergedCveIds);
      setCveInput('');
    }

    setSubmitting(true);
    try {
      const res = await apiClient.advisories.submit({
        title: trimmedTitle,
        externalId: externalId.trim(),
        summary: summary.trim(),
        contentMarkdown: contentMarkdown.trim(),
        sourceUrl: sourceUrl.trim(),
        region,
        cveIds: mergedCveIds,
        affectedPackages: toAffectedPackagesPayload(affectedPackages),
        references: toReferencesPayload(references),
        severity,
        ...(cvssScore !== undefined ? { cvssScore } : {}),
        cvssVector: cvssVector.trim(),
        remediation: remediation.trim(),
        tags: parseCommaList(tagsText),
      });

      if (res.advisory) {
        setCreatedAdvisory(res.advisory);
      } else {
        setCreatedAdvisory({
          id: '',
          sourceId: '',
          sourceSlug: 'manual',
          sourceName: 'Manual Submission',
          externalId: externalId.trim(),
          region,
          title: trimmedTitle,
          summary: summary.trim(),
          contentMarkdown: contentMarkdown.trim(),
          sourceUrl: sourceUrl.trim(),
          severity,
          cvssScore,
          cvssVector: cvssVector.trim(),
          remediation: remediation.trim(),
          trustTier: isTrustedRole
            ? ('TRUST_TIER_TRUSTED' as Advisory['trustTier'])
            : ('TRUST_TIER_REVIEW_REQUIRED' as Advisory['trustTier']),
          reviewStatus: isTrustedRole
            ? ReviewStatus.REVIEW_STATUS_PUBLISHED
            : ReviewStatus.REVIEW_STATUS_PENDING_REVIEW,
          reviewReason: '',
          submittedByType: 'user',
          submittedById: user?.id ?? '',
          submittedByName: user?.username ?? '',
          reviewedById: '',
          cveIds: mergedCveIds,
          affectedPackages: toAffectedPackagesPayload(affectedPackages),
          references: toReferencesPayload(references),
          tags: parseCommaList(tagsText),
          publishedAt: undefined,
          updatedAt: undefined,
          createdAt: undefined,
        });
      }
    } catch (err) {
      setFormError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setSubmitting(false);
    }
  };

  const effectiveCveCount =
    cveIds.length + parseCveTokens(cveInput).length;
  const isPreCveMode = effectiveCveCount === 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            {t('views.submitAdvisory.title')}
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {t('views.submitAdvisory.subtitle')}
          </p>
        </div>

        <Link
          href="/advisories/review"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
        >
          <ClipboardCheck className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
          <span>{t('views.submitAdvisory.openReviewQueue')}</span>
        </Link>
      </header>

      {/* Trust Tier Banner */}
      <div
        role="status"
        data-testid="trust-tier-banner"
        className={`flex items-start gap-3 rounded-lg border p-4 text-xs ${
          isTrustedRole
            ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
            : 'border-amber-500/40 bg-amber-950/30 text-amber-100'
        }`}
      >
        {isTrustedRole ? (
          <ShieldCheck
            className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
            aria-hidden="true"
          />
        ) : (
          <ClipboardCheck
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
            aria-hidden="true"
          />
        )}
        <div>
          <p className="font-semibold">
            {isTrustedRole
              ? t('views.submitAdvisory.trustBannerTrustedTitle')
              : t('views.submitAdvisory.trustBannerReviewTitle')}
          </p>
          <p className="mt-0.5 opacity-90">
            {isTrustedRole
              ? t('views.submitAdvisory.trustBannerTrustedDesc', {
                  role: roleLabel,
                })
              : t('views.submitAdvisory.trustBannerReviewDesc', {
                  role: roleLabel,
                })}
          </p>
        </div>
      </div>

      {/* Confirmation Card after submission */}
      {createdAdvisory && (
        <section
          role="status"
          data-testid="submission-confirmation"
          className="rounded-lg border border-emerald-500/45 bg-emerald-950/25 p-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-200">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                <span>
                  {createdAdvisory.reviewStatus ===
                  ReviewStatus.REVIEW_STATUS_PENDING_REVIEW
                    ? t('views.submitAdvisory.successQueuedTitle')
                    : t('views.submitAdvisory.successPublishedTitle')}
                </span>
              </div>
              <p className="text-xs text-emerald-100/85">
                {createdAdvisory.reviewStatus ===
                ReviewStatus.REVIEW_STATUS_PENDING_REVIEW
                  ? t('views.submitAdvisory.successQueuedDesc')
                  : t('views.submitAdvisory.successPublishedDesc')}
              </p>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="font-medium text-sm text-slate-100">
                  {createdAdvisory.title}
                </span>
                <ReviewStatusBadge status={createdAdvisory.reviewStatus} />
                <SeverityBadge
                  severity={createdAdvisory.severity}
                  score={createdAdvisory.cvssScore}
                />
                {createdAdvisory.cveIds.length === 0 && <PreCveBadge />}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {createdAdvisory.id && (
                <Link
                  href={`/advisories/detail?id=${encodeURIComponent(createdAdvisory.id)}`}
                  className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/20 px-3 py-1.5 text-xs font-medium text-cyan-100 transition-colors hover:bg-cyan-500/30"
                >
                  <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('views.submitAdvisory.viewCreatedAdvisory')}</span>
                </Link>
              )}
              {createdAdvisory.reviewStatus ===
                ReviewStatus.REVIEW_STATUS_PENDING_REVIEW && (
                <Link
                  href="/advisories/review"
                  className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/25"
                >
                  <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('views.submitAdvisory.openReviewQueue')}</span>
                </Link>
              )}
              <button
                type="button"
                onClick={resetForm}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800"
              >
                <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('views.submitAdvisory.submitAnother')}</span>
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Submission Form */}
      <form onSubmit={handleSubmit} className="space-y-6" noValidate>
        {formError && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-rose-500/45 bg-rose-950/35 p-3.5 text-xs text-rose-200"
          >
            <AlertTriangle
              className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
              aria-hidden="true"
            />
            <span>{formError}</span>
          </div>
        )}

        {/* Core Metadata */}
        <section
          aria-labelledby="advisory-metadata-heading"
          className="rounded-lg border border-slate-800 bg-slate-900/60 p-5"
        >
          <h2
            id="advisory-metadata-heading"
            className="mb-4 text-sm font-semibold text-slate-100"
          >
            {t('views.submitAdvisory.sectionMetadata')}
          </h2>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
            {/* Title */}
            <div className="md:col-span-8">
              <label
                htmlFor="advisory-title"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.submitAdvisory.titleLabel')} *
              </label>
              <input
                id="advisory-title"
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={t('views.submitAdvisory.titlePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* External ID */}
            <div className="md:col-span-4">
              <label
                htmlFor="advisory-external-id"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.externalIdLabel')}
              </label>
              <input
                id="advisory-external-id"
                type="text"
                value={externalId}
                onChange={(e) => setExternalId(e.target.value)}
                placeholder={t('views.submitAdvisory.externalIdPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* Summary */}
            <div className="md:col-span-12">
              <label
                htmlFor="advisory-summary"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.summaryLabel')}
              </label>
              <textarea
                id="advisory-summary"
                rows={3}
                value={summary}
                onChange={(e) => setSummary(e.target.value)}
                placeholder={t('views.submitAdvisory.summaryPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* Region */}
            <div className="md:col-span-3">
              <label
                htmlFor="advisory-region"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.regionLabel')}
              </label>
              <select
                id="advisory-region"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {SUBMIT_REGION_OPTIONS.map((code) => {
                  const key = getRegionTranslationKey(code);
                  return (
                    <option key={code} value={code}>
                      {key ? `${code} — ${t(key)}` : code}
                    </option>
                  );
                })}
              </select>
            </div>

            {/* Severity */}
            <div className="md:col-span-3">
              <label
                htmlFor="advisory-severity"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.severityLabel')}
              </label>
              <select
                id="advisory-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {ALL_SEVERITY_OPTIONS.map((sev) => (
                  <option key={sev} value={sev}>
                    {t(getSeverityTranslationKey(sev))}
                  </option>
                ))}
              </select>
            </div>

            {/* CVSS Score */}
            <div className="md:col-span-2">
              <label
                htmlFor="advisory-cvss-score"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.cvssScoreLabel')}
              </label>
              <input
                id="advisory-cvss-score"
                type="number"
                min="0"
                max="10"
                step="0.1"
                value={cvssScoreText}
                onChange={(e) => setCvssScoreText(e.target.value)}
                placeholder={t('views.submitAdvisory.cvssScorePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* CVSS Vector */}
            <div className="md:col-span-4">
              <label
                htmlFor="advisory-cvss-vector"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.cvssVectorLabel')}
              </label>
              <input
                id="advisory-cvss-vector"
                type="text"
                value={cvssVector}
                onChange={(e) => setCvssVector(e.target.value)}
                placeholder={t('views.submitAdvisory.cvssVectorPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* Source URL */}
            <div className="md:col-span-6">
              <label
                htmlFor="advisory-source-url"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.sourceUrlLabel')}
              </label>
              <input
                id="advisory-source-url"
                type="url"
                value={sourceUrl}
                onChange={(e) => setSourceUrl(e.target.value)}
                placeholder={t('views.submitAdvisory.sourceUrlPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* Tags */}
            <div className="md:col-span-6">
              <label
                htmlFor="advisory-tags"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.tagsLabel')}
              </label>
              <input
                id="advisory-tags"
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder={t('views.submitAdvisory.tagsPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {/* 0..N CVE IDs + Pre-CVE Mode Indicator */}
            <div className="md:col-span-12">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="advisory-cve-input"
                  className="text-xs font-medium text-slate-200"
                >
                  {t('views.submitAdvisory.cveIdsLabel')}
                </label>
                {isPreCveMode && <PreCveBadge />}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  id="advisory-cve-input"
                  type="text"
                  value={cveInput}
                  onChange={(e) => setCveInput(e.target.value)}
                  onKeyDown={handleCveKeyDown}
                  placeholder={t('views.submitAdvisory.cveIdsPlaceholder')}
                  className="min-w-[240px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => appendCves(cveInput)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('views.submitAdvisory.addCveButton')}</span>
                </button>
              </div>

              {cveIds.length > 0 && (
                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                  {cveIds.map((cve) => (
                    <span
                      key={cve}
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 font-mono text-xs font-medium text-cyan-200"
                    >
                      <span>{cve}</span>
                      <button
                        type="button"
                        onClick={() => handleRemoveCve(cve)}
                        aria-label={t('views.submitAdvisory.removeCveAria', {
                          cveId: cve,
                        })}
                        className="rounded p-0.5 text-cyan-300 hover:bg-cyan-500/20 hover:text-white"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                </div>
              )}

              {isPreCveMode && (
                <div
                  data-testid="pre-cve-mode-hint"
                  className="mt-2.5 flex items-start gap-2 rounded-md border border-fuchsia-500/35 bg-fuchsia-950/25 px-3 py-2 text-[11px] text-fuchsia-200"
                >
                  <Sparkles
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fuchsia-300"
                    aria-hidden="true"
                  />
                  <div>
                    <span className="font-semibold">
                      {t('views.submitAdvisory.preCveHintTitle')}:{' '}
                    </span>
                    <span className="opacity-90">
                      {t('views.submitAdvisory.preCveHintDesc')}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* Remediation */}
            <div className="md:col-span-12">
              <label
                htmlFor="advisory-remediation"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.submitAdvisory.remediationLabel')}
              </label>
              <textarea
                id="advisory-remediation"
                rows={3}
                value={remediation}
                onChange={(e) => setRemediation(e.target.value)}
                placeholder={t('views.submitAdvisory.remediationPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
        </section>

        {/* Markdown Editor + Live Preview */}
        <MarkdownSplitEditor
          value={contentMarkdown}
          onChange={setContentMarkdown}
        />

        {/* Dynamic Affected Packages Editor */}
        <AffectedPackagesEditor
          rows={affectedPackages}
          onChange={setAffectedPackages}
        />

        {/* Dynamic References Editor */}
        <ReferencesEditor rows={references} onChange={setReferences} />

        {/* Form Actions */}
        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-800 pt-4">
          <button
            type="button"
            onClick={resetForm}
            disabled={submitting}
            className="rounded-md border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            {t('common.reset')}
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 rounded-md border border-cyan-500/60 bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-100 transition-colors hover:bg-cyan-500/30 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {submitting
                ? t('views.submitAdvisory.submitting')
                : isTrustedRole
                  ? t('views.submitAdvisory.submitButtonPublish')
                  : t('views.submitAdvisory.submitButtonQueue')}
            </span>
          </button>
        </div>
      </form>
    </div>
  );
}

export default SubmitAdvisoryView;
