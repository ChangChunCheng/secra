import {
  MatchConfidence,
  ReviewStatus,
  Severity,
  TriageStatus,
  type AffectedPackage,
} from '@/lib/gen/v2/common';
import type { Locale, TranslationKey } from '@/i18n';

export const SEVERITY_FILTER_OPTIONS: readonly Severity[] = [
  Severity.SEVERITY_CRITICAL,
  Severity.SEVERITY_HIGH,
  Severity.SEVERITY_MEDIUM,
  Severity.SEVERITY_LOW,
];

export const ALL_SEVERITY_OPTIONS: readonly Severity[] = [
  Severity.SEVERITY_CRITICAL,
  Severity.SEVERITY_HIGH,
  Severity.SEVERITY_MEDIUM,
  Severity.SEVERITY_LOW,
  Severity.SEVERITY_INFO,
];

export const REGION_OPTIONS = ['US', 'EU', 'JP', 'TW', 'GLOBAL'] as const;
export type RegionCode = (typeof REGION_OPTIONS)[number];

export const TRIAGE_STATUS_OPTIONS: readonly TriageStatus[] = [
  TriageStatus.TRIAGE_STATUS_NEW,
  TriageStatus.TRIAGE_STATUS_INVESTIGATING,
  TriageStatus.TRIAGE_STATUS_MITIGATED,
  TriageStatus.TRIAGE_STATUS_IGNORED,
];

export const REVIEW_STATUS_OPTIONS: readonly ReviewStatus[] = [
  ReviewStatus.REVIEW_STATUS_PUBLISHED,
  ReviewStatus.REVIEW_STATUS_PENDING_REVIEW,
  ReviewStatus.REVIEW_STATUS_REJECTED,
];

const LOCALE_TO_INTL: Record<Locale, string> = {
  'zh-TW': 'zh-TW',
  en: 'en-US',
  ja: 'ja-JP',
};

export function parseCount(value: string | number | undefined | null): number {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : 0;
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

export function formatCount(
  value: string | number | undefined | null,
  locale: Locale,
): string {
  const num = parseCount(value);
  try {
    return new Intl.NumberFormat(LOCALE_TO_INTL[locale] ?? 'en-US').format(num);
  } catch {
    return String(num);
  }
}

export function formatTimestamp(
  iso: string | undefined | null,
  timezone: string,
  locale: Locale,
  options?: { dateOnly?: boolean },
): string {
  if (!iso || iso.trim().length === 0) {
    return '—';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }

  const intlLocale = LOCALE_TO_INTL[locale] ?? 'en-US';
  const formatOptions: Intl.DateTimeFormatOptions = options?.dateOnly
    ? {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
      }
    : {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      };

  try {
    return new Intl.DateTimeFormat(intlLocale, {
      ...formatOptions,
      timeZone: timezone || 'UTC',
    }).format(date);
  } catch {
    return new Intl.DateTimeFormat(intlLocale, {
      ...formatOptions,
      timeZone: 'UTC',
    }).format(date);
  }
}

export function formatCvssScore(score?: number): string {
  if (score === undefined || score === null || Number.isNaN(score)) {
    return '—';
  }
  return score.toFixed(1);
}

export function formatEpssPercent(score?: number): string {
  if (score === undefined || score === null || Number.isNaN(score)) {
    return '—';
  }
  const pct = score <= 1 ? score * 100 : score;
  return `${pct.toFixed(1)}%`;
}

export function formatEpssPercentile(percentile?: number): string | null {
  if (percentile === undefined || percentile === null || Number.isNaN(percentile)) {
    return null;
  }
  const pct = percentile <= 1 ? percentile * 100 : percentile;
  return pct.toFixed(0);
}

export function formatVersionRange(
  pkg: Pick<
    AffectedPackage,
    'versionStart' | 'versionStartInclusive' | 'versionEnd' | 'versionEndInclusive'
  >,
  fallbackLabel: string,
): string {
  const parts: string[] = [];
  if (pkg.versionStart) {
    parts.push(`${pkg.versionStartInclusive ? '>=' : '>'} ${pkg.versionStart}`);
  }
  if (pkg.versionEnd) {
    parts.push(`${pkg.versionEndInclusive ? '<=' : '<'} ${pkg.versionEnd}`);
  }
  return parts.length > 0 ? parts.join(', ') : fallbackLabel;
}

export function getSeverityTranslationKey(severity?: Severity): TranslationKey {
  switch (severity) {
    case Severity.SEVERITY_CRITICAL:
      return 'severity.SEVERITY_CRITICAL';
    case Severity.SEVERITY_HIGH:
      return 'severity.SEVERITY_HIGH';
    case Severity.SEVERITY_MEDIUM:
      return 'severity.SEVERITY_MEDIUM';
    case Severity.SEVERITY_LOW:
      return 'severity.SEVERITY_LOW';
    case Severity.SEVERITY_INFO:
      return 'severity.SEVERITY_INFO';
    case Severity.SEVERITY_UNKNOWN:
      return 'severity.SEVERITY_UNKNOWN';
    default:
      return 'severity.SEVERITY_UNSPECIFIED';
  }
}

export function getTriageStatusTranslationKey(status?: TriageStatus): TranslationKey {
  switch (status) {
    case TriageStatus.TRIAGE_STATUS_NEW:
      return 'triageStatus.TRIAGE_STATUS_NEW';
    case TriageStatus.TRIAGE_STATUS_INVESTIGATING:
      return 'triageStatus.TRIAGE_STATUS_INVESTIGATING';
    case TriageStatus.TRIAGE_STATUS_MITIGATED:
      return 'triageStatus.TRIAGE_STATUS_MITIGATED';
    case TriageStatus.TRIAGE_STATUS_IGNORED:
      return 'triageStatus.TRIAGE_STATUS_IGNORED';
    default:
      return 'triageStatus.TRIAGE_STATUS_UNSPECIFIED';
  }
}

export function getMatchConfidenceTranslationKey(
  confidence?: MatchConfidence,
): TranslationKey {
  switch (confidence) {
    case MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED:
      return 'matchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED';
    case MatchConfidence.MATCH_CONFIDENCE_POTENTIAL:
      return 'matchConfidence.MATCH_CONFIDENCE_POTENTIAL';
    default:
      return 'matchConfidence.MATCH_CONFIDENCE_UNSPECIFIED';
  }
}

export function getReviewStatusTranslationKey(status?: ReviewStatus): TranslationKey {
  switch (status) {
    case ReviewStatus.REVIEW_STATUS_PUBLISHED:
      return 'reviewStatus.REVIEW_STATUS_PUBLISHED';
    case ReviewStatus.REVIEW_STATUS_PENDING_REVIEW:
      return 'reviewStatus.REVIEW_STATUS_PENDING_REVIEW';
    case ReviewStatus.REVIEW_STATUS_REJECTED:
      return 'reviewStatus.REVIEW_STATUS_REJECTED';
    default:
      return 'reviewStatus.REVIEW_STATUS_UNSPECIFIED';
  }
}

export function getRegionTranslationKey(region?: string): TranslationKey | null {
  switch (region?.toUpperCase()) {
    case 'US':
      return 'region.US';
    case 'EU':
      return 'region.EU';
    case 'JP':
      return 'region.JP';
    case 'TW':
      return 'region.TW';
    case 'GLOBAL':
      return 'region.GLOBAL';
    case 'VENDOR':
      return 'region.VENDOR';
    default:
      return null;
  }
}

export function isSafeHttpUrl(url?: string): boolean {
  if (!url) {
    return false;
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}
