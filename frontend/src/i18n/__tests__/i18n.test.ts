import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  detectLocale,
  I18nProvider,
  LOCALE_STORAGE_KEY,
  parseAcceptLanguage,
  useI18n,
} from '@/i18n';

function LocaleProbe() {
  const { locale, setLocale, t } = useI18n();
  return React.createElement(
    'div',
    null,
    React.createElement('span', { 'data-testid': 'active-locale' }, locale),
    React.createElement('span', { 'data-testid': 'dashboard-title' }, t('nav.dashboard')),
    React.createElement(
      'span',
      { 'data-testid': 'interpolated' },
      t('common.paginationPageOf', { page: 2, totalPages: 9 }),
    ),
    React.createElement(
      'button',
      { type: 'button', onClick: () => setLocale('zh-TW') },
      'switch-zh-TW',
    ),
    React.createElement(
      'button',
      { type: 'button', onClick: () => setLocale('ja') },
      'switch-ja',
    ),
    React.createElement(
      'button',
      { type: 'button', onClick: () => setLocale('en') },
      'switch-en',
    ),
  );
}

describe('detectLocale', () => {
  it.each([
    [['zh-TW'], 'zh-TW'],
    [['zh-HK'], 'zh-TW'],
    [['zh-Hant'], 'zh-TW'],
    [['zh-CN'], 'zh-TW'],
    [['zh-Hans'], 'zh-TW'],
    [['zh'], 'zh-TW'],
    [['ja-JP'], 'ja'],
    [['ja'], 'ja'],
    [['en-US'], 'en'],
    [['en-GB'], 'en'],
    [['fr-FR'], 'en'],
    [['de-DE', 'es-ES'], 'en'],
    [[], 'en'],
  ] as const)('maps browser languages %j to %s', (langs, expected) => {
    expect(detectLocale(langs)).toBe(expected);
  });

  it('inspects browser languages in priority order when earlier tags are unsupported', () => {
    expect(detectLocale(['fr-FR', 'ja-JP', 'en-US'])).toBe('ja');
    expect(detectLocale(['de-DE', 'zh-HK', 'en-US'])).toBe('zh-TW');
  });

  it('parses Accept-Language headers sorted by quality weight', () => {
    expect(parseAcceptLanguage('fr-FR,fr;q=0.9,ja-JP;q=0.8,en;q=0.7')).toEqual([
      'fr-FR',
      'fr',
      'ja-JP',
      'en',
    ]);
    expect(detectLocale('fr-FR;q=0.9, zh-TW;q=0.8, en;q=0.5')).toBe('zh-TW');
    expect(detectLocale('es-ES;q=0.9, ja;q=0.7')).toBe('ja');
    expect(detectLocale('fr-FR, de-DE;q=0.8')).toBe('en');
  });

  it('prioritizes explicit persisted user preference over browser languages', () => {
    expect(detectLocale(['ja-JP'], 'zh-TW')).toBe('zh-TW');
    expect(detectLocale(['zh-TW'], 'en')).toBe('en');
    expect(detectLocale(['en-US'], 'ja')).toBe('ja');
  });

  it('falls back to browser languages when persisted preference is invalid', () => {
    expect(detectLocale(['ja-JP'], 'fr-FR')).toBe('ja');
    expect(detectLocale(['zh-CN'], '')).toBe('zh-TW');
  });
});

describe('I18nProvider', () => {
  const originalLanguages = navigator.languages;

  beforeEach(() => {
    window.localStorage.clear();
    document.cookie = 'secra_locale=; path=/; max-age=0';
  });

  afterEach(() => {
    Object.defineProperty(window.navigator, 'languages', {
      configurable: true,
      value: originalLanguages,
    });
    vi.restoreAllMocks();
  });

  it('auto-detects browser locale on mount when no persisted preference exists', async () => {
    Object.defineProperty(window.navigator, 'languages', {
      configurable: true,
      value: ['ja-JP', 'en-US'],
    });

    render(React.createElement(I18nProvider, null, React.createElement(LocaleProbe)));

    await waitFor(() => {
      expect(screen.getByTestId('active-locale')).toHaveTextContent('ja');
    });
    expect(screen.getByTestId('dashboard-title')).toHaveTextContent('インテルダッシュボード');
    expect(document.documentElement.lang).toBe('ja');
  });

  it('honors persisted localStorage preference over browser languages', async () => {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'zh-TW');
    Object.defineProperty(window.navigator, 'languages', {
      configurable: true,
      value: ['en-US'],
    });

    render(React.createElement(I18nProvider, null, React.createElement(LocaleProbe)));

    await waitFor(() => {
      expect(screen.getByTestId('active-locale')).toHaveTextContent('zh-TW');
    });
    expect(screen.getByTestId('dashboard-title')).toHaveTextContent('情資儀表板');
    expect(document.documentElement.lang).toBe('zh-Hant-TW');
  });

  it('supports manual locale switching and persists selection across all 3 locales', async () => {
    render(
      React.createElement(
        I18nProvider,
        { initialLocale: 'en' },
        React.createElement(LocaleProbe),
      ),
    );

    expect(screen.getByTestId('active-locale')).toHaveTextContent('en');
    expect(screen.getByTestId('dashboard-title')).toHaveTextContent('Intel Dashboard');
    expect(screen.getByTestId('interpolated')).toHaveTextContent('Page 2 of 9');

    fireEvent.click(screen.getByText('switch-zh-TW'));
    expect(screen.getByTestId('active-locale')).toHaveTextContent('zh-TW');
    expect(screen.getByTestId('dashboard-title')).toHaveTextContent('情資儀表板');
    expect(screen.getByTestId('interpolated')).toHaveTextContent('第 2 頁 / 共 9 頁');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('zh-TW');

    fireEvent.click(screen.getByText('switch-ja'));
    expect(screen.getByTestId('active-locale')).toHaveTextContent('ja');
    expect(screen.getByTestId('dashboard-title')).toHaveTextContent('インテルダッシュボード');
    expect(screen.getByTestId('interpolated')).toHaveTextContent('2 / 9 ページ');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('ja');

    fireEvent.click(screen.getByText('switch-en'));
    expect(screen.getByTestId('active-locale')).toHaveTextContent('en');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('en');
  });
});
