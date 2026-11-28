'use client';

import { Flame, ShieldAlert, Sparkles } from 'lucide-react';
import { useI18n } from '@/i18n';
import {
  MatchConfidence,
  ReviewStatus,
  Severity,
  TriageStatus,
} from '@/lib/gen/v2/common';
import {
  formatCvssScore,
  getMatchConfidenceTranslationKey,
  getRegionTranslationKey,
  getReviewStatusTranslationKey,
  getSeverityTranslationKey,
  getTriageStatusTranslationKey,
} from './format';

const SEVERITY_STYLES: Record<Severity, string> = {
  [Severity.SEVERITY_CRITICAL]:
    'border-rose-500/50 bg-rose-500/15 text-rose-300',
  [Severity.SEVERITY_HIGH]:
    'border-orange-500/50 bg-orange-500/15 text-orange-300',
  [Severity.SEVERITY_MEDIUM]:
    'border-amber-500/50 bg-amber-500/15 text-amber-300',
  [Severity.SEVERITY_LOW]:
    'border-sky-500/40 bg-sky-500/15 text-sky-300',
  [Severity.SEVERITY_INFO]:
    'border-slate-600 bg-slate-800/80 text-slate-300',
  [Severity.SEVERITY_UNKNOWN]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
  [Severity.SEVERITY_UNSPECIFIED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
  [Severity.UNRECOGNIZED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
};

export interface SeverityBadgeProps {
  severity?: Severity;
  score?: number;
  size?: 'sm' | 'md';
}

export function SeverityBadge({
  severity = Severity.SEVERITY_UNSPECIFIED,
  score,
  size = 'sm',
}: SeverityBadgeProps) {
  const { t } = useI18n();
  const label = t(getSeverityTranslationKey(severity));
  const style =
    SEVERITY_STYLES[severity] ?? SEVERITY_STYLES[Severity.SEVERITY_UNSPECIFIED];
  const sizeClass =
    size === 'md'
      ? 'px-2.5 py-1 text-xs gap-1.5'
      : 'px-2 py-0.5 text-[11px] gap-1';

  return (
    <span
      className={`inline-flex items-center rounded-md border font-semibold whitespace-nowrap ${style} ${sizeClass}`}
    >
      <span>{label}</span>
      {score !== undefined && !Number.isNaN(score) && (
        <span className="font-mono opacity-90">{formatCvssScore(score)}</span>
      )}
    </span>
  );
}

export interface KEVBadgeProps {
  ransomware?: boolean;
  compact?: boolean;
}

export function KEVBadge({ ransomware, compact }: KEVBadgeProps) {
  const { t } = useI18n();
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border border-red-500/60 bg-red-500/20 font-semibold whitespace-nowrap text-red-200 ${
        compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      }`}
      title={ransomware ? t('views.vulnerabilities.kevRansomwareYes') : t('common.kev')}
    >
      <Flame className="h-3 w-3 shrink-0 text-red-400" aria-hidden="true" />
      <span>{t('common.kev')}</span>
      {ransomware && !compact && (
        <ShieldAlert className="h-3 w-3 shrink-0 text-amber-300" aria-hidden="true" />
      )}
    </span>
  );
}

const REGION_STYLES: Record<string, string> = {
  US: 'border-blue-500/40 bg-blue-500/10 text-blue-300',
  EU: 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300',
  JP: 'border-pink-500/40 bg-pink-500/10 text-pink-300',
  TW: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  GLOBAL: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300',
  VENDOR: 'border-violet-500/40 bg-violet-500/10 text-violet-300',
};

export interface RegionBadgeProps {
  region?: string;
  showCodeOnly?: boolean;
}

export function RegionBadge({ region, showCodeOnly = false }: RegionBadgeProps) {
  const { t } = useI18n();
  const normalized = (region || 'GLOBAL').toUpperCase();
  const style =
    REGION_STYLES[normalized] ?? 'border-slate-700 bg-slate-800/80 text-slate-300';
  const key = getRegionTranslationKey(normalized);
  const label = showCodeOnly ? normalized : key ? t(key) : normalized;

  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wide whitespace-nowrap ${style}`}
    >
      {label}
    </span>
  );
}

export function PreCveBadge() {
  const { t } = useI18n();
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-fuchsia-500/40 bg-fuchsia-500/15 px-2 py-0.5 text-[10px] font-semibold whitespace-nowrap text-fuchsia-200">
      <Sparkles className="h-3 w-3 shrink-0 text-fuchsia-300" aria-hidden="true" />
      <span>{t('common.preCve')}</span>
    </span>
  );
}

const TRIAGE_STYLES: Record<TriageStatus, string> = {
  [TriageStatus.TRIAGE_STATUS_NEW]:
    'border-sky-500/40 bg-sky-500/15 text-sky-300',
  [TriageStatus.TRIAGE_STATUS_INVESTIGATING]:
    'border-amber-500/40 bg-amber-500/15 text-amber-300',
  [TriageStatus.TRIAGE_STATUS_MITIGATED]:
    'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  [TriageStatus.TRIAGE_STATUS_IGNORED]:
    'border-slate-600 bg-slate-800/80 text-slate-400',
  [TriageStatus.TRIAGE_STATUS_UNSPECIFIED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
  [TriageStatus.UNRECOGNIZED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
};

export function TriageStatusBadge({ status }: { status?: TriageStatus }) {
  const { t } = useI18n();
  const resolved = status ?? TriageStatus.TRIAGE_STATUS_UNSPECIFIED;
  const style =
    TRIAGE_STYLES[resolved] ?? TRIAGE_STYLES[TriageStatus.TRIAGE_STATUS_UNSPECIFIED];
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${style}`}
    >
      {t(getTriageStatusTranslationKey(resolved))}
    </span>
  );
}

export function MatchConfidenceBadge({
  confidence,
}: {
  confidence?: MatchConfidence;
}) {
  const { t } = useI18n();
  const isConfirmed =
    confidence === MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED;
  const style = isConfirmed
    ? 'border-rose-500/45 bg-rose-500/15 text-rose-200'
    : 'border-amber-500/40 bg-amber-500/15 text-amber-200';
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold whitespace-nowrap ${style}`}
    >
      {t(getMatchConfidenceTranslationKey(confidence))}
    </span>
  );
}

const REVIEW_STYLES: Record<ReviewStatus, string> = {
  [ReviewStatus.REVIEW_STATUS_PUBLISHED]:
    'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  [ReviewStatus.REVIEW_STATUS_PENDING_REVIEW]:
    'border-amber-500/40 bg-amber-500/15 text-amber-300',
  [ReviewStatus.REVIEW_STATUS_REJECTED]:
    'border-rose-500/40 bg-rose-500/15 text-rose-300',
  [ReviewStatus.REVIEW_STATUS_UNSPECIFIED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
  [ReviewStatus.UNRECOGNIZED]:
    'border-slate-700 bg-slate-800/60 text-slate-400',
};

export function ReviewStatusBadge({ status }: { status?: ReviewStatus }) {
  const { t } = useI18n();
  const resolved = status ?? ReviewStatus.REVIEW_STATUS_UNSPECIFIED;
  const style =
    REVIEW_STYLES[resolved] ?? REVIEW_STYLES[ReviewStatus.REVIEW_STATUS_UNSPECIFIED];
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${style}`}
    >
      {t(getReviewStatusTranslationKey(resolved))}
    </span>
  );
}
