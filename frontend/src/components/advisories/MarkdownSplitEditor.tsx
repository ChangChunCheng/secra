'use client';

import { useState } from 'react';
import { Columns2, Eye, Pencil } from 'lucide-react';
import { MarkdownBlock } from '@/components/intel/MarkdownBlock';
import { useI18n } from '@/i18n';

export type EditorMode = 'split' | 'write' | 'preview';

export interface MarkdownSplitEditorProps {
  id?: string;
  value: string;
  onChange: (nextValue: string) => void;
  placeholder?: string;
  minRows?: number;
}

export function MarkdownSplitEditor({
  id = 'advisory-content-markdown',
  value,
  onChange,
  placeholder,
  minRows = 10,
}: MarkdownSplitEditorProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<EditorMode>('split');

  const modes: { id: EditorMode; label: string; icon: typeof Columns2 }[] = [
    { id: 'split', label: t('views.submitAdvisory.modeSplit'), icon: Columns2 },
    { id: 'write', label: t('views.submitAdvisory.modeWrite'), icon: Pencil },
    { id: 'preview', label: t('views.submitAdvisory.modePreview'), icon: Eye },
  ];

  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/90 px-4 py-2.5">
        <label
          htmlFor={id}
          className="text-xs font-semibold tracking-wide text-slate-200"
        >
          {t('views.submitAdvisory.sectionMarkdown')}
        </label>
        <div
          role="tablist"
          aria-label="Markdown editor view mode"
          className="inline-flex rounded-md border border-slate-700 bg-slate-950/90 p-0.5 text-[11px]"
        >
          {modes.map((m) => {
            const Icon = m.icon;
            const active = mode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setMode(m.id)}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium transition-colors ${
                  active
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="h-3 w-3" aria-hidden="true" />
                <span>{m.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div
        className={
          mode === 'split'
            ? 'grid grid-cols-1 divide-y divide-slate-800 lg:grid-cols-2 lg:divide-x lg:divide-y-0'
            : 'block'
        }
      >
        {(mode === 'split' || mode === 'write') && (
          <div className="p-3">
            <textarea
              id={id}
              rows={minRows}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              placeholder={
                placeholder ?? t('views.submitAdvisory.markdownPlaceholder')
              }
              className="w-full resize-y rounded-md border border-slate-800 bg-slate-950/80 p-3 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        )}

        {(mode === 'split' || mode === 'preview') && (
          <div
            data-testid="markdown-live-preview"
            className="min-h-[220px] bg-slate-950/40 p-4"
          >
            {value.trim().length > 0 ? (
              <MarkdownBlock content={value} />
            ) : (
              <p className="text-xs italic text-slate-500">
                {t('views.submitAdvisory.markdownPreviewEmpty')}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default MarkdownSplitEditor;
