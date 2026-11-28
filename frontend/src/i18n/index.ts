export {
  DEFAULT_LOCALE,
  isSupportedLocale,
  LOCALE_COOKIE_NAME,
  LOCALE_LABELS,
  LOCALE_META,
  LOCALE_STORAGE_KEY,
  SUPPORTED_LOCALES,
  type Locale,
  type LocaleMeta,
} from './locales';
export {
  detectLocale,
  getBrowserLanguages,
  normalizeLocaleTag,
  parseAcceptLanguage,
  persistLocale,
  readPersistedLocale,
} from './detect';
export {
  getDictionary,
  I18nProvider,
  translate,
  useI18n,
  type I18nContextValue,
  type I18nProviderProps,
  type TranslationVars,
} from './provider';
export type { Dictionary, TranslationKey } from './dictionaries/en';
