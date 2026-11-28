'use client';

import { Globe } from 'lucide-react';
import {
  LOCALE_META,
  SUPPORTED_LOCALES,
  useI18n,
  type Locale,
} from '@/i18n';

export interface LocaleSwitcherProps {
  className?: string;
  compact?: boolean;
}

export function LocaleSwitcher({ className = '', compact = false }: LocaleSwitcherProps) {
  const { locale, setLocale, t } = useI18n();

  return (
    <div
      className={`inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:border-slate-600 ${className}`}
    >
      <Globe className="h-3.5 w-3.5 shrink-0 text-cyan-400" aria-hidden="true" />
      <label className="sr-only" htmlFor="secra-locale-select">
        {t('locale.label')}
      </label>
      <select
        id="secra-locale-select"
        aria-label={t('locale.switcherAriaLabel')}
        value={locale}
        onChange={(e) => setLocale(e.target.value as Locale)}
        className="cursor-pointer bg-transparent pr-1 font-medium text-slate-100 outline-none focus:text-cyan-300"
      >
        {SUPPORTED_LOCALES.map((code) => (
          <option key={code} value={code} className="bg-slate-900 text-slate-100">
            {compact ? LOCALE_META[code].shortLabel : LOCALE_META[code].label}
          </option>
        ))}
      </select>
    </div>
  );
}

export default LocaleSwitcher;
