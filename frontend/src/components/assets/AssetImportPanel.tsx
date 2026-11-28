'use client';

import {
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileUp,
  ShieldAlert,
  UploadCloud,
  X,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { ImportAssetsResponse } from '@/lib/gen/v2/asset';

export type ImportFormat = 'cyclonedx_json' | 'csv' | 'json';

function inferImportFormat(filename: string, content: string): ImportFormat {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.csv')) {
    return 'csv';
  }
  if (
    lower.includes('cyclonedx') ||
    lower.endsWith('.cdx.json') ||
    /"bomFormat"\s*:\s*"CycloneDX"/i.test(content)
  ) {
    return 'cyclonedx_json';
  }
  if (lower.endsWith('.json')) {
    return 'json';
  }
  return 'cyclonedx_json';
}

export interface AssetImportPanelProps {
  teamId: string;
  onImported: (result: ImportAssetsResponse) => void;
  onInspectExposures?: () => void;
  onClose?: () => void;
}

export function AssetImportPanel({
  teamId,
  onImported,
  onInspectExposures,
  onClose,
}: AssetImportPanelProps) {
  const { t } = useI18n();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [format, setFormat] = useState<ImportFormat>('cyclonedx_json');
  const [payloadText, setPayloadText] = useState('');
  const [selectedFilename, setSelectedFilename] = useState<string | null>(null);
  const [replaceExisting, setReplaceExisting] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ImportAssetsResponse | null>(null);

  const readSelectedFile = async (file: File) => {
    setError(null);
    setResult(null);
    try {
      const text = await file.text();
      setSelectedFilename(file.name);
      setPayloadText(text);
      setFormat(inferImportFormat(file.name, text));
    } catch {
      setError(t('errors.unexpected'));
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void readSelectedFile(file);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void readSelectedFile(file);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);

    if (!payloadText.trim()) {
      setError(t('views.teamAssets.importPayloadRequired'));
      return;
    }

    setImporting(true);
    try {
      const res = await apiClient.assets.import({
        teamId,
        format,
        payloadText,
        replaceExisting,
      });
      setResult(res);
      onImported(res);
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setImporting(false);
    }
  };

  return (
    <section
      aria-labelledby="asset-import-panel-title"
      className="rounded-lg border border-cyan-500/30 bg-slate-900/80 p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2
            id="asset-import-panel-title"
            className="flex items-center gap-2 text-sm font-semibold text-slate-100"
          >
            <FileUp className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <span>{t('views.teamAssets.importTitle')}</span>
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {t('views.teamAssets.importSubtitle')}
          </p>
        </div>

        {onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label={t('common.close')}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        )}
      </div>

      <form onSubmit={handleSubmit} className="mt-4 space-y-4">
        {/* Format selector */}
        <div className="flex flex-wrap items-center gap-3">
          <label
            htmlFor="asset-import-format"
            className="text-xs font-medium text-slate-200"
          >
            {t('views.teamAssets.importFormatLabel')}
          </label>
          <select
            id="asset-import-format"
            value={format}
            onChange={(e) => setFormat(e.target.value as ImportFormat)}
            className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="cyclonedx_json">
              {t('views.teamAssets.formatCycloneDX')}
            </option>
            <option value="csv">{t('views.teamAssets.formatCsv')}</option>
            <option value="json">{t('views.teamAssets.formatJson')}</option>
          </select>
        </div>

        {/* Drag-and-drop zone + File Picker */}
        <div
          data-testid="asset-import-dropzone"
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-6 text-center transition-colors ${
            dragging
              ? 'border-cyan-400 bg-cyan-500/10'
              : 'border-slate-700 bg-slate-950/60 hover:border-slate-600 hover:bg-slate-950'
          }`}
        >
          <UploadCloud
            className="h-7 w-7 text-cyan-400"
            aria-hidden="true"
          />
          <p className="mt-2 text-xs font-medium text-slate-200">
            {t('views.teamAssets.dropzoneTitle')}
          </p>
          <p className="mt-0.5 text-[11px] text-slate-400">
            {t('views.teamAssets.dropzoneHint')}
          </p>
          {selectedFilename && (
            <span className="mt-2 rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-[11px] text-cyan-200">
              {t('views.teamAssets.selectedFile', { filename: selectedFilename })}
            </span>
          )}
          <input
            ref={fileInputRef}
            data-testid="asset-import-file-input"
            type="file"
            accept=".json,.csv,.cdx.json,application/json,text/csv"
            onChange={handleFileChange}
            className="hidden"
          />
        </div>

        {/* Direct paste textarea */}
        <div>
          <label
            htmlFor="asset-import-payload"
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            {t('views.teamAssets.pasteLabel')}
          </label>
          <textarea
            id="asset-import-payload"
            rows={6}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            placeholder={t('views.teamAssets.pastePlaceholder')}
            className="w-full rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        {/* Replace Existing checkbox + Submit */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={replaceExisting}
              onChange={(e) => setReplaceExisting(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 accent-cyan-500"
            />
            <span>{t('views.teamAssets.replaceExistingLabel')}</span>
          </label>

          <button
            type="submit"
            disabled={importing}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/60 bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-100 transition-colors hover:bg-cyan-500/30 disabled:opacity-50"
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {importing
                ? t('views.teamAssets.importing')
                : t('views.teamAssets.importSubmit')}
            </span>
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-rose-500/45 bg-rose-950/35 p-3 text-xs text-rose-200"
          >
            <AlertTriangle
              className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
              aria-hidden="true"
            />
            <span>{error}</span>
          </div>
        )}

        {/* Import Result Summary */}
        {result && (
          <div
            role="status"
            data-testid="asset-import-result"
            className="space-y-3 rounded-lg border border-emerald-500/40 bg-emerald-950/25 p-4 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-emerald-200">
                <CheckCircle2
                  className="h-4 w-4 text-emerald-400"
                  aria-hidden="true"
                />
                <span>{t('views.teamAssets.importResultTitle')}</span>
              </div>

              {onInspectExposures && result.exposuresDetected > 0 && (
                <button
                  type="button"
                  onClick={onInspectExposures}
                  className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/45 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-200 hover:bg-rose-500/25"
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('views.teamAssets.viewDetectedExposures')}</span>
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-emerald-200">
                {t('views.teamAssets.importImported', {
                  count: result.importedCount,
                })}
              </span>
              <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-cyan-200">
                {t('views.teamAssets.importUpdated', {
                  count: result.updatedCount,
                })}
              </span>
              <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-300">
                {t('views.teamAssets.importSkipped', {
                  count: result.skippedCount,
                })}
              </span>
              <span className="rounded border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-200">
                {t('views.teamAssets.importExposuresDetected', {
                  count: result.exposuresDetected,
                })}
              </span>
            </div>

            {result.errors && result.errors.length > 0 && (
              <div className="rounded-md border border-amber-500/35 bg-amber-950/30 p-3 text-amber-100">
                <p className="font-semibold text-amber-200">
                  {t('views.teamAssets.importWarningsTitle', {
                    count: result.errors.length,
                  })}
                </p>
                <ul className="mt-1.5 list-disc space-y-1 pl-4 font-mono text-[11px] text-amber-100/85">
                  {result.errors.map((errItem, idx) => (
                    <li key={`${errItem.rowIndex}-${idx}`}>
                      #{errItem.rowIndex}
                      {errItem.identifier ? ` (${errItem.identifier})` : ''}:{' '}
                      {errItem.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </form>
    </section>
  );
}

export default AssetImportPanel;
