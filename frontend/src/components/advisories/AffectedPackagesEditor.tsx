'use client';

import { Package, Plus, Trash2 } from 'lucide-react';
import { useI18n } from '@/i18n';
import { VersionScheme, type AffectedPackage } from '@/lib/gen/v2/common';

export interface AffectedPackageDraft {
  key: string;
  vendorNorm: string;
  productNorm: string;
  ecosystem: string;
  versionScheme: VersionScheme;
  versionStart: string;
  versionStartInclusive: boolean;
  versionEnd: string;
  versionEndInclusive: boolean;
  fixedVersion: string;
  cpe: string;
  purl: string;
}

export function createEmptyPackageDraft(index: number): AffectedPackageDraft {
  return {
    key: `pkg-draft-${Date.now()}-${index}`,
    vendorNorm: '',
    productNorm: '',
    ecosystem: '',
    versionScheme: VersionScheme.VERSION_SCHEME_SEMVER,
    versionStart: '',
    versionStartInclusive: true,
    versionEnd: '',
    versionEndInclusive: false,
    fixedVersion: '',
    cpe: '',
    purl: '',
  };
}

export function toAffectedPackagesPayload(
  drafts: AffectedPackageDraft[],
): AffectedPackage[] {
  return drafts
    .filter(
      (d) =>
        d.vendorNorm.trim() ||
        d.productNorm.trim() ||
        d.cpe.trim() ||
        d.purl.trim(),
    )
    .map((d) => ({
      id: '',
      advisoryId: '',
      vulnerabilityId: '',
      vendorNorm: d.vendorNorm.trim(),
      productNorm: d.productNorm.trim(),
      ecosystem: d.ecosystem.trim(),
      versionScheme: d.versionScheme,
      versionStart: d.versionStart.trim(),
      versionStartInclusive: d.versionStartInclusive,
      versionEnd: d.versionEnd.trim(),
      versionEndInclusive: d.versionEndInclusive,
      fixedVersion: d.fixedVersion.trim(),
      cpe: d.cpe.trim(),
      purl: d.purl.trim(),
    }));
}

export interface AffectedPackagesEditorProps {
  rows: AffectedPackageDraft[];
  onChange: (nextRows: AffectedPackageDraft[]) => void;
}

export function AffectedPackagesEditor({
  rows,
  onChange,
}: AffectedPackagesEditorProps) {
  const { t } = useI18n();

  const handleAdd = () => {
    onChange([...rows, createEmptyPackageDraft(rows.length)]);
  };

  const handleRemove = (key: string) => {
    onChange(rows.filter((r) => r.key !== key));
  };

  const handleUpdate = <K extends keyof AffectedPackageDraft>(
    key: string,
    field: K,
    value: AffectedPackageDraft[K],
  ) => {
    onChange(rows.map((r) => (r.key === key ? { ...r, [field]: value } : r)));
  };

  return (
    <section
      aria-labelledby="affected-packages-editor-heading"
      className="rounded-lg border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Package className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <h2
            id="affected-packages-editor-heading"
            className="text-sm font-semibold text-slate-100"
          >
            {t('views.submitAdvisory.sectionAffectedPackages')}
          </h2>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
            {rows.length}
          </span>
        </div>
        <button
          type="button"
          onClick={handleAdd}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-500/25"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.submitAdvisory.addPackageButton')}</span>
        </button>
      </div>

      <div className="p-4">
        {rows.length === 0 ? (
          <p className="rounded-md border border-dashed border-slate-800 bg-slate-950/40 px-4 py-5 text-center text-xs text-slate-400">
            {t('views.submitAdvisory.noPackagesHint')}
          </p>
        ) : (
          <div className="space-y-4">
            {rows.map((row, index) => {
              const prefix = `pkg-${index}`;
              return (
                <div
                  key={row.key}
                  className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
                >
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-semibold text-slate-400">
                      #{index + 1}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRemove(row.key)}
                      aria-label={t('views.submitAdvisory.removePackageAria')}
                      className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-300 transition-colors hover:bg-rose-500/20"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      <span>{t('common.delete')}</span>
                    </button>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <div>
                      <label
                        htmlFor={`${prefix}-vendor`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgVendorLabel')}
                      </label>
                      <input
                        id={`${prefix}-vendor`}
                        type="text"
                        value={row.vendorNorm}
                        onChange={(e) =>
                          handleUpdate(row.key, 'vendorNorm', e.target.value)
                        }
                        placeholder={t('views.submitAdvisory.pkgVendorPlaceholder')}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor={`${prefix}-product`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgProductLabel')}
                      </label>
                      <input
                        id={`${prefix}-product`}
                        type="text"
                        value={row.productNorm}
                        onChange={(e) =>
                          handleUpdate(row.key, 'productNorm', e.target.value)
                        }
                        placeholder={t('views.submitAdvisory.pkgProductPlaceholder')}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor={`${prefix}-ecosystem`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgEcosystemLabel')}
                      </label>
                      <input
                        id={`${prefix}-ecosystem`}
                        type="text"
                        value={row.ecosystem}
                        onChange={(e) =>
                          handleUpdate(row.key, 'ecosystem', e.target.value)
                        }
                        placeholder={t(
                          'views.submitAdvisory.pkgEcosystemPlaceholder',
                        )}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor={`${prefix}-scheme`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgVersionSchemeLabel')}
                      </label>
                      <select
                        id={`${prefix}-scheme`}
                        value={row.versionScheme}
                        onChange={(e) =>
                          handleUpdate(
                            row.key,
                            'versionScheme',
                            e.target.value as VersionScheme,
                          )
                        }
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                      >
                        <option value={VersionScheme.VERSION_SCHEME_SEMVER}>
                          {t('views.submitAdvisory.schemeSemver')}
                        </option>
                        <option value={VersionScheme.VERSION_SCHEME_VENDOR}>
                          {t('views.submitAdvisory.schemeVendor')}
                        </option>
                        <option value={VersionScheme.VERSION_SCHEME_EXACT}>
                          {t('views.submitAdvisory.schemeExact')}
                        </option>
                        <option value={VersionScheme.VERSION_SCHEME_UNKNOWN}>
                          {t('views.submitAdvisory.schemeUnknown')}
                        </option>
                      </select>
                    </div>

                    <div>
                      <div className="mb-1 flex items-center justify-between gap-2">
                        <label
                          htmlFor={`${prefix}-start`}
                          className="text-[11px] font-medium text-slate-300"
                        >
                          {t('views.submitAdvisory.pkgVersionStartLabel')}
                        </label>
                        <label className="inline-flex items-center gap-1 text-[10px] text-slate-400">
                          <input
                            type="checkbox"
                            checked={row.versionStartInclusive}
                            onChange={(e) =>
                              handleUpdate(
                                row.key,
                                'versionStartInclusive',
                                e.target.checked,
                              )
                            }
                            className="h-3 w-3 rounded border-slate-600 bg-slate-900 accent-cyan-500"
                          />
                          <span>{t('views.submitAdvisory.pkgInclusive')}</span>
                        </label>
                      </div>
                      <input
                        id={`${prefix}-start`}
                        type="text"
                        value={row.versionStart}
                        onChange={(e) =>
                          handleUpdate(row.key, 'versionStart', e.target.value)
                        }
                        placeholder={t(
                          'views.submitAdvisory.pkgVersionStartPlaceholder',
                        )}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <div className="mb-1 flex items-center justify-between gap-2">
                        <label
                          htmlFor={`${prefix}-end`}
                          className="text-[11px] font-medium text-slate-300"
                        >
                          {t('views.submitAdvisory.pkgVersionEndLabel')}
                        </label>
                        <label className="inline-flex items-center gap-1 text-[10px] text-slate-400">
                          <input
                            type="checkbox"
                            checked={row.versionEndInclusive}
                            onChange={(e) =>
                              handleUpdate(
                                row.key,
                                'versionEndInclusive',
                                e.target.checked,
                              )
                            }
                            className="h-3 w-3 rounded border-slate-600 bg-slate-900 accent-cyan-500"
                          />
                          <span>{t('views.submitAdvisory.pkgInclusive')}</span>
                        </label>
                      </div>
                      <input
                        id={`${prefix}-end`}
                        type="text"
                        value={row.versionEnd}
                        onChange={(e) =>
                          handleUpdate(row.key, 'versionEnd', e.target.value)
                        }
                        placeholder={t(
                          'views.submitAdvisory.pkgVersionEndPlaceholder',
                        )}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor={`${prefix}-fixed`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgFixedVersionLabel')}
                      </label>
                      <input
                        id={`${prefix}-fixed`}
                        type="text"
                        value={row.fixedVersion}
                        onChange={(e) =>
                          handleUpdate(row.key, 'fixedVersion', e.target.value)
                        }
                        placeholder={t(
                          'views.submitAdvisory.pkgFixedVersionPlaceholder',
                        )}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor={`${prefix}-cpe`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgCpeLabel')}
                      </label>
                      <input
                        id={`${prefix}-cpe`}
                        type="text"
                        value={row.cpe}
                        onChange={(e) =>
                          handleUpdate(row.key, 'cpe', e.target.value)
                        }
                        placeholder={t('views.submitAdvisory.pkgCpePlaceholder')}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>

                    <div className="sm:col-span-2 lg:col-span-4">
                      <label
                        htmlFor={`${prefix}-purl`}
                        className="mb-1 block text-[11px] font-medium text-slate-300"
                      >
                        {t('views.submitAdvisory.pkgPurlLabel')}
                      </label>
                      <input
                        id={`${prefix}-purl`}
                        type="text"
                        value={row.purl}
                        onChange={(e) =>
                          handleUpdate(row.key, 'purl', e.target.value)
                        }
                        placeholder={t('views.submitAdvisory.pkgPurlPlaceholder')}
                        className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}

export default AffectedPackagesEditor;
