'use client';

import { useState } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import { TrustTier } from '@/lib/gen/v2/common';
import type { Source } from '@/lib/gen/v2/source';

export interface CustomSourceModalProps {
  onClose: () => void;
  onCreated: (source: Source) => void;
}

const CUSTOM_PROTOCOLS = [
  { value: 'csaf_2_0', labelKey: 'views.admin.protocolCsaf' as const },
  { value: 'rss', labelKey: 'views.admin.protocolRss' as const },
  { value: 'atom', labelKey: 'views.admin.protocolAtom' as const },
];

const REGION_CHOICES = ['GLOBAL', 'VENDOR', 'US', 'EU', 'JP', 'TW'] as const;

const TRUST_TIER_CHOICES = [
  {
    value: TrustTier.TRUST_TIER_TRUSTED,
    labelKey: 'trustTier.TRUST_TIER_TRUSTED' as const,
  },
  {
    value: TrustTier.TRUST_TIER_OFFICIAL,
    labelKey: 'trustTier.TRUST_TIER_OFFICIAL' as const,
  },
  {
    value: TrustTier.TRUST_TIER_REVIEW_REQUIRED,
    labelKey: 'trustTier.TRUST_TIER_REVIEW_REQUIRED' as const,
  },
];

export function CustomSourceModal({
  onClose,
  onCreated,
}: CustomSourceModalProps) {
  const { t } = useI18n();

  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [region, setRegion] = useState<string>('VENDOR');
  const [protocol, setProtocol] = useState<string>('csaf_2_0');
  const [trustTier, setTrustTier] = useState<TrustTier>(
    TrustTier.TRUST_TIER_TRUSTED,
  );
  const [priorityRank, setPriorityRank] = useState<string>('15');
  const [scheduleCron, setScheduleCron] = useState<string>('0 */30 * * * *');
  const [feedUrl, setFeedUrl] = useState('');
  const [authHeader, setAuthHeader] = useState('');
  const [authToken, setAuthToken] = useState('');
  const [enabled, setEnabled] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const normalizedSlug = slug.trim().toLowerCase();
    const trimmedName = name.trim();
    const trimmedFeedUrl = feedUrl.trim();

    if (!normalizedSlug || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(normalizedSlug)) {
      setError(t('views.admin.sourceSlugRequired'));
      return;
    }
    if (!trimmedName) {
      setError(t('views.admin.sourceNameRequired'));
      return;
    }
    try {
      const parsed = new URL(trimmedFeedUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        setError(t('views.admin.sourceFeedUrlRequired'));
        return;
      }
    } catch {
      setError(t('views.admin.sourceFeedUrlRequired'));
      return;
    }

    const parsedPriority = Number.parseInt(priorityRank, 10);
    const config: Record<string, unknown> = {
      feed_url: trimmedFeedUrl,
    };
    if (scheduleCron.trim()) {
      config.schedule_cron = scheduleCron.trim();
    }
    if (authHeader.trim()) {
      config.auth_header = authHeader.trim();
    }
    if (authToken.trim()) {
      config.auth_token = authToken.trim();
    }

    setSubmitting(true);
    try {
      const res = await apiClient.sources.create({
        slug: normalizedSlug,
        name: trimmedName,
        category: 'vendor',
        region,
        protocol,
        trustTier,
        priorityRank:
          Number.isFinite(parsedPriority) && parsedPriority > 0
            ? parsedPriority
            : 15,
        config,
        enabled,
      });

      if (res.source) {
        onCreated(res.source);
      } else {
        onClose();
      }
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="custom-source-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
    >
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2
              id="custom-source-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.admin.customSourceModalTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t('views.admin.customSourceModalSubtitle')}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('common.close')}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-5">
          {error && (
            <div
              role="alert"
              className="rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
            >
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="custom-source-slug"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceSlugLabel')} *
              </label>
              <input
                id="custom-source-slug"
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder={t('views.admin.sourceSlugPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="custom-source-name"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceNameLabel')} *
              </label>
              <input
                id="custom-source-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('views.admin.sourceNamePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="custom-source-protocol"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceProtocolLabel')}
              </label>
              <select
                id="custom-source-protocol"
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {CUSTOM_PROTOCOLS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="custom-source-region"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceRegionLabel')}
              </label>
              <select
                id="custom-source-region"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {REGION_CHOICES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="custom-source-priority"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourcePriorityLabel')}
              </label>
              <input
                id="custom-source-priority"
                type="number"
                min={1}
                max={100}
                value={priorityRank}
                onChange={(e) => setPriorityRank(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="custom-source-trust-tier"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceTrustTierLabel')}
              </label>
              <select
                id="custom-source-trust-tier"
                value={trustTier}
                onChange={(e) => setTrustTier(e.target.value as TrustTier)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {TRUST_TIER_CHOICES.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="custom-source-schedule"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceScheduleLabel')}
              </label>
              <input
                id="custom-source-schedule"
                type="text"
                value={scheduleCron}
                onChange={(e) => setScheduleCron(e.target.value)}
                placeholder={t('views.admin.sourceSchedulePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="custom-source-feed-url"
              className="mb-1 block text-xs font-medium text-slate-300"
            >
              {t('views.admin.sourceFeedUrlLabel')} *
            </label>
            <input
              id="custom-source-feed-url"
              type="url"
              value={feedUrl}
              onChange={(e) => setFeedUrl(e.target.value)}
              placeholder={t('views.admin.sourceFeedUrlPlaceholder')}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="custom-source-auth-header"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceAuthHeaderLabel')}
              </label>
              <input
                id="custom-source-auth-header"
                type="text"
                value={authHeader}
                onChange={(e) => setAuthHeader(e.target.value)}
                placeholder={t('views.admin.sourceAuthHeaderPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="custom-source-auth-token"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.admin.sourceAuthTokenLabel')}
              </label>
              <input
                id="custom-source-auth-token"
                type="password"
                value={authToken}
                onChange={(e) => setAuthToken(e.target.value)}
                placeholder={t('views.admin.sourceAuthTokenPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
            />
            <span>{t('views.admin.sourceEnabledLabel')}</span>
          </label>

          <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              disabled={submitting}
              onClick={onClose}
              className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-md border border-cyan-500/50 bg-cyan-500/20 px-4 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
            >
              {submitting ? t('common.loading') : t('common.create')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default CustomSourceModal;
