export const SUPPORTED_LOCALES = ['zh-TW', 'en', 'ja'] as const;

export type Locale = (typeof SUPPORTED_LOCALES)[number];

export const DEFAULT_LOCALE: Locale = 'en';

export const LOCALE_STORAGE_KEY = 'secra_locale';
export const LOCALE_COOKIE_NAME = 'secra_locale';

export interface LocaleMeta {
  code: Locale;
  label: string;
  shortLabel: string;
  htmlLang: string;
}

export const LOCALE_META: Record<Locale, LocaleMeta> = {
  'zh-TW': {
    code: 'zh-TW',
    label: '繁體中文',
    shortLabel: '繁中',
    htmlLang: 'zh-Hant-TW',
  },
  en: {
    code: 'en',
    label: 'English',
    shortLabel: 'EN',
    htmlLang: 'en',
  },
  ja: {
    code: 'ja',
    label: '日本語',
    shortLabel: '日本語',
    htmlLang: 'ja',
  },
};

export const LOCALE_LABELS: Record<Locale, string> = {
  'zh-TW': LOCALE_META['zh-TW'].label,
  en: LOCALE_META.en.label,
  ja: LOCALE_META.ja.label,
};

export function isSupportedLocale(value: unknown): value is Locale {
  return (
    typeof value === 'string' &&
    (SUPPORTED_LOCALES as readonly string[]).includes(value)
  );
}
