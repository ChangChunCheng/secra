'use client';

import { Link2, Plus, Trash2 } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { AdvisoryReference } from '@/lib/gen/v2/common';

export interface ReferenceDraft {
  key: string;
  url: string;
  label: string;
}

export function createEmptyReferenceDraft(index: number): ReferenceDraft {
  return {
    key: `ref-draft-${Date.now()}-${index}`,
    url: '',
    label: '',
  };
}

export function toReferencesPayload(
  drafts: ReferenceDraft[],
): AdvisoryReference[] {
  return drafts
    .filter((d) => d.url.trim().length > 0)
    .map((d) => ({
      id: '',
      url: d.url.trim(),
      source: d.label.trim(),
      tags: d.label.trim() ? [d.label.trim()] : [],
    }));
}

export interface ReferencesEditorProps {
  rows: ReferenceDraft[];
  onChange: (nextRows: ReferenceDraft[]) => void;
}

export function ReferencesEditor({ rows, onChange }: ReferencesEditorProps) {
  const { t } = useI18n();

  const handleAdd = () => {
    onChange([...rows, createEmptyReferenceDraft(rows.length)]);
  };

  const handleRemove = (key: string) => {
    onChange(rows.filter((r) => r.key !== key));
  };

  const handleUpdate = (
    key: string,
    field: 'url' | 'label',
    value: string,
  ) => {
    onChange(rows.map((r) => (r.key === key ? { ...r, [field]: value } : r)));
  };

  return (
    <section
      aria-labelledby="references-editor-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Link2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="references-editor-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.submitAdvisory.sectionReferences')}
          </h2>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
            {rows.length}
          </span>
        </div>
        <button
          type="button"
          onClick={handleAdd}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.submitAdvisory.addReferenceButton')}</span>
        </button>
      </div>

      <div className="p-4">
        {rows.length === 0 ? (
          <p className="rounded-md border border-dashed border-slate-800 bg-slate-950/40 px-4 py-4 text-center text-xs text-slate-400">
            {t('views.submitAdvisory.noReferencesHint')}
          </p>
        ) : (
          <div className="space-y-3">
            {rows.map((row, index) => (
              <div
                key={row.key}
                className="grid grid-cols-1 items-end gap-3 rounded-md border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-12"
              >
                <div className="sm:col-span-6">
                  <label
                    htmlFor={`ref-url-${index}`}
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    {t('views.submitAdvisory.refUrlLabel')}
                  </label>
                  <input
                    id={`ref-url-${index}`}
                    type="url"
                    value={row.url}
                    onChange={(e) => handleUpdate(row.key, 'url', e.target.value)}
                    placeholder={t('views.submitAdvisory.refUrlPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div className="sm:col-span-4">
                  <label
                    htmlFor={`ref-label-${index}`}
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    {t('views.submitAdvisory.refLabelLabel')}
                  </label>
                  <input
                    id={`ref-label-${index}`}
                    type="text"
                    value={row.label}
                    onChange={(e) => handleUpdate(row.key, 'label', e.target.value)}
                    placeholder={t('views.submitAdvisory.refLabelPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div className="sm:col-span-2">
                  <button
                    type="button"
                    onClick={() => handleRemove(row.key)}
                    aria-label={t('views.submitAdvisory.removeReferenceAria')}
                    className="inline-flex w-full items-center justify-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('common.delete')}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

export default ReferencesEditor;
