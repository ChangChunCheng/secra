'use client';

import { useState, type FormEvent } from 'react';
import Link from 'next/link';
import {
  Bot,
  CheckCircle2,
  MessageSquarePlus,
  Send,
  Server,
  ShieldCheck,
  User,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Exposure } from '@/lib/gen/v2/asset';
import { TriageStatus } from '@/lib/gen/v2/common';
import type { TriageNote, TriageRecord } from '@/lib/gen/v2/vulnerability';
import { MatchConfidenceBadge, TriageStatusBadge } from './Badges';
import {
  formatTimestamp,
  getTriageStatusTranslationKey,
  TRIAGE_STATUS_OPTIONS,
} from './format';
import { MarkdownBlock } from './MarkdownBlock';

export interface TriagePanelProps {
  vulnerabilityId: string;
  teamId: string | null;
  teamSlug: string | null;
  teamName: string | null;
  exposures: Exposure[];
  triageRecord?: TriageRecord;
  triageNotes: TriageNote[];
  timezone: string;
  onTriageUpdated: (update: {
    triageRecord?: TriageRecord;
    triageNote?: TriageNote;
  }) => void;
}

export function TriagePanel({
  vulnerabilityId,
  teamId,
  teamSlug,
  teamName,
  exposures,
  triageRecord,
  triageNotes,
  timezone,
  onTriageUpdated,
}: TriagePanelProps) {
  const { t, locale } = useI18n();
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [statusFeedback, setStatusFeedback] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  const [noteBody, setNoteBody] = useState('');
  const [submittingNote, setSubmittingNote] = useState(false);
  const [noteError, setNoteError] = useState<string | null>(null);

  const currentStatus =
    triageRecord?.status ?? TriageStatus.TRIAGE_STATUS_NEW;

  const handleStatusChange = async (nextStatus: TriageStatus) => {
    if (!teamId || updatingStatus || nextStatus === currentStatus) {
      return;
    }
    setUpdatingStatus(true);
    setStatusError(null);
    setStatusFeedback(null);

    try {
      const res = await apiClient.vulnerabilities.updateTriageStatus({
        teamId,
        vulnerabilityId,
        advisoryId: '',
        status: nextStatus,
        noteMarkdown: '',
      });
      onTriageUpdated({
        triageRecord: res.triageRecord,
        triageNote: res.triageNote,
      });
      setStatusFeedback(t('views.vulnerabilities.triageStatusSaved'));
    } catch (err) {
      setStatusError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAddNote = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = noteBody.trim();
    if (!teamId || !trimmed || submittingNote) {
      return;
    }

    setSubmittingNote(true);
    setNoteError(null);

    try {
      const res = await apiClient.vulnerabilities.addTriageNote({
        teamId,
        vulnerabilityId,
        advisoryId: '',
        bodyMarkdown: trimmed,
      });
      setNoteBody('');
      onTriageUpdated({
        triageRecord: res.triageRecord,
        triageNote: res.triageNote,
      });
    } catch (err) {
      setNoteError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setSubmittingNote(false);
    }
  };

  if (!teamId) {
    return (
      <aside className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2>{t('views.vulnerabilities.triageSection')}</h2>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          {t('views.vulnerabilities.noTeamSelected')}
        </p>
      </aside>
    );
  }

  return (
    <aside className="space-y-4">
      {/* Team Exposures */}
      <section
        aria-labelledby="team-exposure-heading"
        className="rounded-lg border border-slate-800 bg-slate-900/60"
      >
        <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2
              id="team-exposure-heading"
              className="text-sm font-semibold text-slate-100"
            >
              {t('views.vulnerabilities.teamExposureSection')}
            </h2>
          </div>
          {teamSlug && (
            <Link
              href={`/teams/${encodeURIComponent(teamSlug)}/assets`}
              className="font-mono text-[11px] text-cyan-400 hover:text-cyan-300"
            >
              {teamName || teamSlug}
            </Link>
          )}
        </div>

        <div className="p-4">
          {exposures.length === 0 ? (
            <p className="text-xs text-slate-400">
              {t('views.vulnerabilities.noExposuresForCve')}
            </p>
          ) : (
            <ul className="space-y-2.5">
              {exposures.map((exp) => (
                <li
                  key={exp.id}
                  className="rounded-md border border-slate-800 bg-slate-950/70 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="text-xs font-semibold text-slate-100">
                        {exp.assetName}
                      </span>
                      {exp.assetVersion && (
                        <span className="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          v{exp.assetVersion}
                        </span>
                      )}
                    </div>
                    <MatchConfidenceBadge confidence={exp.matchConfidence} />
                  </div>
                  {exp.matchedReason && (
                    <p className="mt-1.5 text-[11px] text-slate-400">
                      {exp.matchedReason}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* Team Triage Status & Notes */}
      <section
        aria-labelledby="team-triage-heading"
        className="rounded-lg border border-slate-800 bg-slate-900/60"
      >
        <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <MessageSquarePlus className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2
              id="team-triage-heading"
              className="text-sm font-semibold text-slate-100"
            >
              {t('views.vulnerabilities.triageSection')}
            </h2>
          </div>
          <TriageStatusBadge status={currentStatus} />
        </div>

        <div className="space-y-4 p-4">
          {/* Triage Status Selector */}
          <div>
            <label
              htmlFor="triage-status-select"
              className="block text-[11px] font-semibold tracking-wider text-slate-400 uppercase"
            >
              {t('common.triageStatus')}
            </label>
            <div className="mt-2 grid grid-cols-2 gap-1.5">
              {TRIAGE_STATUS_OPTIONS.map((statusOption) => {
                const isSelected = currentStatus === statusOption;
                return (
                  <button
                    key={statusOption}
                    type="button"
                    disabled={updatingStatus}
                    aria-pressed={isSelected}
                    onClick={() => void handleStatusChange(statusOption)}
                    className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors disabled:opacity-50 ${
                      isSelected
                        ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200'
                        : 'border-slate-700/80 bg-slate-950/60 text-slate-300 hover:border-slate-600 hover:bg-slate-800'
                    }`}
                  >
                    {t(getTriageStatusTranslationKey(statusOption))}
                  </button>
                );
              })}
            </div>
            <select
              id="triage-status-select"
              aria-label={t('common.triageStatus')}
              value={currentStatus}
              disabled={updatingStatus}
              onChange={(e) => void handleStatusChange(e.target.value as TriageStatus)}
              className="sr-only"
            >
              {TRIAGE_STATUS_OPTIONS.map((statusOption) => (
                <option key={statusOption} value={statusOption}>
                  {t(getTriageStatusTranslationKey(statusOption))}
                </option>
              ))}
            </select>

            {triageRecord?.updatedByName && (
              <p className="mt-2 text-[11px] text-slate-400">
                {t('views.vulnerabilities.triageUpdatedBy', {
                  actor: triageRecord.updatedByName,
                  time: formatTimestamp(triageRecord.updatedAt, timezone, locale),
                })}
              </p>
            )}

            {statusFeedback && (
              <p
                role="status"
                className="mt-2 inline-flex items-center gap-1 text-[11px] text-emerald-300"
              >
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{statusFeedback}</span>
              </p>
            )}

            {statusError && (
              <p role="alert" className="mt-2 text-[11px] text-rose-300">
                {statusError}
              </p>
            )}
          </div>

          {/* Triage Notes Timeline */}
          <div className="border-t border-slate-800 pt-4">
            <h3 className="text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
              {t('common.triageNotes')} ({triageNotes.length})
            </h3>

            {triageNotes.length === 0 ? (
              <p className="mt-2 text-xs text-slate-500">
                {t('views.vulnerabilities.triageNoteEmpty')}
              </p>
            ) : (
              <ul className="mt-2.5 space-y-2.5">
                {triageNotes.map((note) => {
                  const isAgent = note.authorType?.toLowerCase() === 'agent';
                  return (
                    <li
                      key={note.id}
                      className="rounded-md border border-slate-800 bg-slate-950/70 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              isAgent
                                ? 'bg-violet-500/20 text-violet-300'
                                : 'bg-slate-800 text-slate-300'
                            }`}
                          >
                            {isAgent ? (
                              <Bot className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <User className="h-3 w-3" aria-hidden="true" />
                            )}
                            {isAgent
                              ? t('views.vulnerabilities.authorAgent')
                              : t('views.vulnerabilities.authorHuman')}
                          </span>
                          <span className="font-medium text-slate-200">
                            {note.authorName || note.authorId}
                          </span>
                        </div>
                        <time
                          dateTime={note.createdAt || ''}
                          className="font-mono text-[10px] text-slate-500"
                        >
                          {formatTimestamp(note.createdAt, timezone, locale)}
                        </time>
                      </div>
                      <div className="mt-2">
                        <MarkdownBlock content={note.bodyMarkdown} className="text-xs" />
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}

            {/* Markdown Note Composer */}
            <form onSubmit={handleAddNote} className="mt-3 space-y-2">
              <textarea
                rows={3}
                value={noteBody}
                onChange={(e) => setNoteBody(e.target.value)}
                placeholder={t('views.vulnerabilities.triageNotePlaceholder')}
                aria-label={t('common.triageNote')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500/80 focus:ring-1 focus:ring-cyan-500/40"
              />
              {noteError && (
                <p role="alert" className="text-[11px] text-rose-300">
                  {noteError}
                </p>
              )}
              <button
                type="submit"
                disabled={submittingNote || noteBody.trim().length === 0}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {submittingNote
                    ? t('views.vulnerabilities.triageNoteSubmitting')
                    : t('views.vulnerabilities.triageNoteSubmit')}
                </span>
              </button>
            </form>
          </div>
        </div>
      </section>
    </aside>
  );
}

export default TriagePanel;
