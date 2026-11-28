import {
  DEFAULT_LOCALE,
  isSupportedLocale,
  LOCALE_COOKIE_NAME,
  LOCALE_STORAGE_KEY,
  type Locale,
} from './locales';

/**
 * Normalizes a BCP-47 language tag (e.g. "zh-HK", "zh_CN", "ja-JP", "en-US")
 * to a supported SECRA locale, or returns null when the tag does not match
 * any supported language family.
 */
export function normalizeLocaleTag(tag: string | null | undefined): Locale | null {
  if (!tag) {
    return null;
  }

  const normalized = tag.trim().toLowerCase().replace(/_/g, '-');
  if (!normalized || normalized === '*') {
    return null;
  }

  if (normalized === 'zh' || normalized.startsWith('zh-')) {
    return 'zh-TW';
  }

  if (normalized === 'ja' || normalized.startsWith('ja-')) {
    return 'ja';
  }

  if (normalized === 'en' || normalized.startsWith('en-')) {
    return 'en';
  }

  return null;
}

/**
 * Parses an HTTP Accept-Language header into an ordered array of language tags
 * sorted by descending quality factor (q), preserving declaration order on ties.
 */
export function parseAcceptLanguage(header: string | null | undefined): string[] {
  if (!header) {
    return [];
  }

  return header
    .split(',')
    .map((part, index) => {
      const [rawTag, ...params] = part.trim().split(';');
      const tag = rawTag?.trim() ?? '';
      let quality = 1;

      for (const param of params) {
        const [key, value] = param.trim().split('=');
        if (key?.toLowerCase() === 'q' && value !== undefined) {
          const parsed = Number.parseFloat(value);
          if (!Number.isNaN(parsed) && parsed >= 0 && parsed <= 1) {
            quality = parsed;
          }
        }
      }

      return { tag, quality, index };
    })
    .filter((entry) => entry.tag.length > 0 && entry.quality > 0)
    .sort((a, b) => {
      if (b.quality !== a.quality) {
        return b.quality - a.quality;
      }
      return a.index - b.index;
    })
    .map((entry) => entry.tag);
}

/**
 * Resolves the active SECRA locale according to docs/architecture.md Section 8:
 * 1. Explicit persisted user preference (localStorage / cookie / user profile) if valid.
 * 2. Browser languages (navigator.languages or Accept-Language header) in priority order:
 *    - any zh* (zh, zh-TW, zh-HK, zh-Hant, zh-CN, zh-Hans, ...) -> "zh-TW"
 *    - any ja* (ja, ja-JP, ...) -> "ja"
 *    - any en* -> "en"
 * 3. Fallback -> "en".
 */
export function detectLocale(
  languages?: readonly string[] | string | null,
  persistedPreference?: string | null,
): Locale {
  const trimmedPref = persistedPreference?.trim();
  if (trimmedPref) {
    if (isSupportedLocale(trimmedPref)) {
      return trimmedPref;
    }
    const normalizedPref = normalizeLocaleTag(trimmedPref);
    if (normalizedPref) {
      return normalizedPref;
    }
  }

  const candidates =
    typeof languages === 'string'
      ? parseAcceptLanguage(languages)
      : Array.isArray(languages)
        ? languages
        : [];

  for (const candidate of candidates) {
    const matched = normalizeLocaleTag(candidate);
    if (matched) {
      return matched;
    }
  }

  return DEFAULT_LOCALE;
}

/**
 * Reads a persisted locale preference from localStorage first, then document.cookie.
 * Safe to invoke during SSR (returns null when window/document are unavailable).
 */
export function readPersistedLocale(): Locale | null {
  if (typeof window === 'undefined') {
    return null;
  }

  try {
    const stored = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (isSupportedLocale(stored)) {
      return stored;
    }
  } catch {
    // Ignore storage access errors (private mode / disabled storage).
  }

  if (typeof document !== 'undefined' && document.cookie) {
    const cookies = document.cookie.split(';');
    for (const rawCookie of cookies) {
      const [rawKey, ...rawValue] = rawCookie.trim().split('=');
      if (rawKey === LOCALE_COOKIE_NAME) {
        const value = decodeURIComponent(rawValue.join('='));
        if (isSupportedLocale(value)) {
          return value;
        }
      }
    }
  }

  return null;
}

/**
 * Persists a user-selected locale to localStorage and a 1-year SameSite=Lax cookie.
 */
export function persistLocale(locale: Locale): void {
  if (typeof window === 'undefined') {
    return;
  }

  try {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage access errors.
  }

  if (typeof document !== 'undefined') {
    document.cookie = `${LOCALE_COOKIE_NAME}=${encodeURIComponent(locale)}; path=/; max-age=31536000; SameSite=Lax`;
  }
}

/**
 * Returns browser languages safely in browser environments.
 */
export function getBrowserLanguages(): readonly string[] {
  if (typeof navigator === 'undefined') {
    return [];
  }

  if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
    return navigator.languages;
  }

  if (navigator.language) {
    return [navigator.language];
  }

  return [];
}
