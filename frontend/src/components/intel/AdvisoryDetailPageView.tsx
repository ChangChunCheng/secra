'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { ArrowLeft } from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import { useAppSelector } from '@/lib/store';
import { AdvisoryDetailContent } from './AdvisoryDetailContent';
import { EmptyPanel, ErrorPanel, LoadingPanel } from './StatePanels';

export function AdvisoryDetailPageView() {
  const { t } = useI18n();
  const searchParams = useSearchParams();
  const timezone = useAppSelector((state) => state.ui.timezone);
  const advisoryId = (searchParams.get('id') ?? '').trim();

  const [advisory, setAdvisory] = useState<Advisory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);

  const fetchAdvisory = useCallback(async () => {
    if (!advisoryId) {
      setAdvisory(null);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    setNotFound(false);

    try {
      const res = await apiClient.advisories.get(advisoryId);
      if (!res.advisory) {
        setNotFound(true);
        setAdvisory(null);
      } else {
        setAdvisory(res.advisory);
      }
    } catch (err) {
      if (err instanceof ApiError && err.isNotFound) {
        setNotFound(true);
        setAdvisory(null);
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
  }, [advisoryId, t]);

  useEffect(() => {
    void fetchAdvisory();
  }, [fetchAdvisory]);

  return (
    <div className="space-y-5">
      <Link
        href="/advisories"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-cyan-300"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{t('views.advisories.backToAdvisories')}</span>
      </Link>

      {!advisoryId ? (
        <EmptyPanel
          title={t('views.advisories.missingAdvisoryId')}
          description={t('views.advisories.subtitle')}
        />
      ) : loading ? (
        <LoadingPanel rows={6} />
      ) : error ? (
        <ErrorPanel message={error} onRetry={() => void fetchAdvisory()} />
      ) : notFound || !advisory ? (
        <EmptyPanel
          title={t('views.advisories.advisoryNotFound')}
          description={advisoryId}
        />
      ) : (
        <article className="rounded-lg border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <AdvisoryDetailContent advisory={advisory} timezone={timezone} />
        </article>
      )}
    </div>
  );
}

export default AdvisoryDetailPageView;
