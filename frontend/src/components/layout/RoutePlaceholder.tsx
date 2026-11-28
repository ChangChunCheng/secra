'use client';

import { Layers } from 'lucide-react';
import { useI18n, type TranslationKey } from '@/i18n';

export interface RoutePlaceholderProps {
  titleKey: TranslationKey;
  subtitleKey: TranslationKey;
  routePath: string;
  teamSlug?: string;
}

export function RoutePlaceholder({
  titleKey,
  subtitleKey,
  routePath,
  teamSlug,
}: RoutePlaceholderProps) {
  const { t } = useI18n();

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-semibold tracking-tight text-slate-100">
              {t(titleKey)}
            </h1>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
              {t('views.placeholderBadge')}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">{t(subtitleKey)}</p>
        </div>
        <div className="flex items-center gap-2">
          {teamSlug && (
            <span className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-sky-300">
              {t('views.activeTeamContext', { slug: teamSlug })}
            </span>
          )}
          <span className="rounded-md border border-slate-800 bg-slate-900/80 px-2.5 py-1 font-mono text-xs text-slate-400">
            {routePath}
          </span>
        </div>
      </div>

      <div className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-slate-700 bg-slate-800 text-cyan-400">
          <Layers className="h-4 w-4" aria-hidden="true" />
        </div>
        <p className="text-sm leading-relaxed text-slate-300">
          {t('views.placeholderDescription')}
        </p>
      </div>
    </section>
  );
}

export default RoutePlaceholder;
