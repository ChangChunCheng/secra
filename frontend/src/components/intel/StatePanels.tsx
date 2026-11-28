'use client';

import { AlertTriangle, Inbox, RefreshCw } from 'lucide-react';
import { useI18n } from '@/i18n';

export function LoadingPanel({ rows = 5 }: { rows?: number }) {
  const { t } = useI18n();
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={t('common.loading')}
      className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/60 p-5"
    >
      <span className="sr-only">{t('common.loading')}</span>
      {Array.from({ length: rows }).map((_, idx) => (
        <div
          key={idx}
          className="h-10 animate-pulse rounded-md bg-slate-800/70"
        />
      ))}
    </div>
  );
}

export interface ErrorPanelProps {
  message?: string | null;
  onRetry?: () => void;
}

export function ErrorPanel({ message, onRetry }: ErrorPanelProps) {
  const { t } = useI18n();
  return (
    <div
      role="alert"
      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle
          className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
          aria-hidden="true"
        />
        <div>
          <p className="font-semibold text-rose-100">{t('common.errorTitle')}</p>
          <p className="mt-0.5 text-xs text-rose-200/80">
            {message || t('errors.unexpected')}
          </p>
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-100 transition-colors hover:bg-rose-500/25"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('common.errorRetry')}</span>
        </button>
      )}
    </div>
  );
}

export interface EmptyPanelProps {
  title?: string;
  description?: string;
  action?: React.ReactNode;
}

export function EmptyPanel({ title, description, action }: EmptyPanelProps) {
  const { t } = useI18n();
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800 bg-slate-900/50 px-6 py-10 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-full border border-slate-700 bg-slate-800/90 text-slate-400">
        <Inbox className="h-5 w-5" aria-hidden="true" />
      </div>
      <p className="mt-3 text-sm font-medium text-slate-200">
        {title || t('common.emptyStateTitle')}
      </p>
      <p className="mt-1 max-w-md text-xs text-slate-400">
        {description || t('common.emptyStateDescription')}
      </p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
