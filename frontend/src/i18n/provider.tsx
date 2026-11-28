'use client';

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  useSyncExternalStore,
} from 'react';
import {
  detectLocale,
  getBrowserLanguages,
  persistLocale,
  readPersistedLocale,
} from './detect';
import {
  DEFAULT_LOCALE,
  isSupportedLocale,
  LOCALE_META,
  SUPPORTED_LOCALES,
  type Locale,
} from './locales';
import { en, type Dictionary, type TranslationKey } from './dictionaries/en';
import { zhTW } from './dictionaries/zh-TW';
import { ja } from './dictionaries/ja';

const DICTIONARIES: Record<Locale, Dictionary> = {
  'zh-TW': zhTW,
  en,
  ja,
};

export type TranslationVars = Record<string, string | number>;

export function getDictionary(locale: Locale): Dictionary {
  return DICTIONARIES[locale] ?? DICTIONARIES[DEFAULT_LOCALE];
}

export function translate(
  dictionary: Dictionary,
  key: TranslationKey,
  vars?: TranslationVars,
): string {
  const segments = key.split('.');
  let current: unknown = dictionary;

  for (const segment of segments) {
    if (current && typeof current === 'object' && segment in current) {
      current = (current as Record<string, unknown>)[segment];
    } else {
      current = undefined;
      break;
    }
  }

  const template = typeof current === 'string' ? current : key;
  if (!vars) {
    return template;
  }

  return template.replace(/\{(\w+)\}/g, (match, token: string) => {
    const replacement = vars[token];
    return replacement === undefined ? match : String(replacement);
  });
}

export interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  dictionary: Dictionary;
  t: (key: TranslationKey, vars?: TranslationVars) => string;
  supportedLocales: readonly Locale[];
}

const I18nContext = createContext<I18nContextValue | null>(null);

const subscribeHydration = () => () => {};
const getClientSnapshot = () => true;
const getServerSnapshot = () => false;

export interface I18nProviderProps {
  children?: React.ReactNode;
  initialLocale?: Locale;
  userLocale?: string | null;
}

export function I18nProvider({
  children,
  initialLocale,
  userLocale,
}: I18nProviderProps) {
  const isClient = useSyncExternalStore(
    subscribeHydration,
    getClientSnapshot,
    getServerSnapshot,
  );
  const [selectedLocale, setSelectedLocale] = useState<Locale | null>(
    initialLocale ?? null,
  );

  const locale: Locale = useMemo(() => {
    if (selectedLocale) {
      return selectedLocale;
    }
    if (!isClient) {
      return DEFAULT_LOCALE;
    }
    const persisted = readPersistedLocale();
    return detectLocale(getBrowserLanguages(), persisted ?? userLocale);
  }, [isClient, selectedLocale, userLocale]);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = LOCALE_META[locale].htmlLang;
    }
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    if (!isSupportedLocale(next)) {
      return;
    }
    setSelectedLocale(next);
    persistLocale(next);
  }, []);

  const dictionary = useMemo(() => getDictionary(locale), [locale]);

  const t = useCallback(
    (key: TranslationKey, vars?: TranslationVars) => translate(dictionary, key, vars),
    [dictionary],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      setLocale,
      dictionary,
      t,
      supportedLocales: SUPPORTED_LOCALES,
    }),
    [locale, setLocale, dictionary, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const context = useContext(I18nContext);
  if (!context) {
    throw new Error('useI18n must be used within an I18nProvider');
  }
  return context;
}
