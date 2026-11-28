'use client';

import { useState, type FormEvent } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Asset } from '@/lib/gen/v2/asset';

export const ASSET_TYPE_OPTIONS: { value: string; labelKey: TranslationKey }[] =
  [
    { value: 'software', labelKey: 'views.teamAssets.typeSoftware' },
    { value: 'library', labelKey: 'views.teamAssets.typeLibrary' },
    { value: 'firmware', labelKey: 'views.teamAssets.typeFirmware' },
    { value: 'hardware', labelKey: 'views.teamAssets.typeHardware' },
    { value: 'os', labelKey: 'views.teamAssets.typeOs' },
    { value: 'container', labelKey: 'views.teamAssets.typeContainer' },
    { value: 'service', labelKey: 'views.teamAssets.typeService' },
  ];

export function getAssetTypeLabelKey(assetType?: string): TranslationKey | null {
  const normalized = (assetType || '').toLowerCase();
  const found = ASSET_TYPE_OPTIONS.find((opt) => opt.value === normalized);
  return found ? found.labelKey : null;
}

function parseKeywords(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export interface AssetFormModalProps {
  teamId: string;
  editingAsset: Asset | null;
  onClose: () => void;
  onSaved: (asset: Asset, isEdit: boolean) => void;
}

export function AssetFormModal({
  teamId,
  editingAsset,
  onClose,
  onSaved,
}: AssetFormModalProps) {
  const { t } = useI18n();
  const isEdit = Boolean(editingAsset);

  const [name, setName] = useState(editingAsset?.name ?? '');
  const [assetType, setAssetType] = useState(
    editingAsset?.assetType || 'software',
  );
  const [vendorNorm, setVendorNorm] = useState(editingAsset?.vendorNorm ?? '');
  const [productNorm, setProductNorm] = useState(
    editingAsset?.productNorm ?? '',
  );
  const [version, setVersion] = useState(editingAsset?.version ?? '');
  const [cpe, setCpe] = useState(editingAsset?.cpe ?? '');
  const [purl, setPurl] = useState(editingAsset?.purl ?? '');
  const [keywordsText, setKeywordsText] = useState(
    editingAsset?.keywords?.join(', ') ?? '',
  );

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setError(t('views.teamAssets.formNameRequired'));
      return;
    }

    const keywords = parseKeywords(keywordsText);
    setSaving(true);
    try {
      if (editingAsset) {
        const res = await apiClient.assets.update({
          teamId,
          id: editingAsset.id,
          name: trimmedName,
          assetType,
          vendorNorm: vendorNorm.trim(),
          productNorm: productNorm.trim(),
          version: version.trim(),
          cpe: cpe.trim(),
          purl: purl.trim(),
          keywords,
          replaceKeywords: true,
        });
        const updated = res.asset ?? {
          ...editingAsset,
          name: trimmedName,
          assetType,
          vendorNorm: vendorNorm.trim(),
          productNorm: productNorm.trim(),
          version: version.trim(),
          cpe: cpe.trim(),
          purl: purl.trim(),
          keywords,
        };
        onSaved(updated, true);
      } else {
        const res = await apiClient.assets.create({
          teamId,
          name: trimmedName,
          assetType,
          vendorNorm: vendorNorm.trim(),
          productNorm: productNorm.trim(),
          version: version.trim(),
          cpe: cpe.trim(),
          purl: purl.trim(),
          keywords,
        });
        const created: Asset = res.asset ?? {
          id: '',
          teamId,
          name: trimmedName,
          assetType,
          vendorNorm: vendorNorm.trim(),
          productNorm: productNorm.trim(),
          version: version.trim(),
          cpe: cpe.trim(),
          purl: purl.trim(),
          keywords,
          sourceFormat: 'manual',
          metadata: undefined,
          createdAt: undefined,
          updatedAt: undefined,
        };
        onSaved(created, false);
      }
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="asset-form-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2
            id="asset-form-modal-title"
            className="text-base font-semibold text-slate-100"
          >
            {isEdit
              ? t('views.teamAssets.editAsset')
              : t('views.teamAssets.addAsset')}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('common.close')}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4" noValidate>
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

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="asset-form-name"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.teamAssets.formNameLabel')} *
              </label>
              <input
                id="asset-form-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('views.teamAssets.formNamePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="asset-form-type"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.teamAssets.formTypeLabel')}
              </label>
              <select
                id="asset-form-type"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {ASSET_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="asset-form-vendor"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formVendorLabel')}
              </label>
              <input
                id="asset-form-vendor"
                type="text"
                value={vendorNorm}
                onChange={(e) => setVendorNorm(e.target.value)}
                placeholder={t('views.teamAssets.formVendorPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="asset-form-product"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formProductLabel')}
              </label>
              <input
                id="asset-form-product"
                type="text"
                value={productNorm}
                onChange={(e) => setProductNorm(e.target.value)}
                placeholder={t('views.teamAssets.formProductPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="asset-form-version"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formVersionLabel')}
              </label>
              <input
                id="asset-form-version"
                type="text"
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder={t('views.teamAssets.formVersionPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="asset-form-cpe"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formCpeLabel')}
              </label>
              <input
                id="asset-form-cpe"
                type="text"
                value={cpe}
                onChange={(e) => setCpe(e.target.value)}
                placeholder={t('views.teamAssets.formCpePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="asset-form-purl"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formPurlLabel')}
              </label>
              <input
                id="asset-form-purl"
                type="text"
                value={purl}
                onChange={(e) => setPurl(e.target.value)}
                placeholder={t('views.teamAssets.formPurlPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="asset-form-keywords"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                {t('views.teamAssets.formKeywordsLabel')}
              </label>
              <input
                id="asset-form-keywords"
                type="text"
                value={keywordsText}
                onChange={(e) => setKeywordsText(e.target.value)}
                placeholder={t('views.teamAssets.formKeywordsPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md border border-cyan-500/60 bg-cyan-500/20 px-4 py-1.5 text-xs font-semibold text-cyan-100 transition-colors hover:bg-cyan-500/30 disabled:opacity-50"
            >
              {isEdit ? t('common.save') : t('common.create')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default AssetFormModal;
