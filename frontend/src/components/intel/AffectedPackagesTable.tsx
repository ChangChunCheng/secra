'use client';

import { useState } from 'react';
import { Check, Copy, Package } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { AffectedPackage } from '@/lib/gen/v2/common';
import { formatVersionRange } from './format';

export interface AffectedPackagesTableProps {
  packages: AffectedPackage[];
  compact?: boolean;
}

export function AffectedPackagesTable({
  packages,
  compact = false,
}: AffectedPackagesTableProps) {
  const { t } = useI18n();
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // Clipboard API unavailable in restricted environments.
    }
  };

  if (!packages || packages.length === 0) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950/40 px-4 py-6 text-center text-xs text-slate-400">
        {t('views.vulnerabilities.noAffectedPackages')}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
      <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
        <thead className="bg-slate-900/90 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
          <tr>
            <th scope="col" className="px-3.5 py-2.5">
              {t('views.vulnerabilities.pkgVendor')}
            </th>
            <th scope="col" className="px-3.5 py-2.5">
              {t('views.vulnerabilities.pkgProduct')}
            </th>
            {!compact && (
              <th scope="col" className="px-3.5 py-2.5">
                {t('views.vulnerabilities.pkgEcosystem')}
              </th>
            )}
            <th scope="col" className="px-3.5 py-2.5">
              {t('views.vulnerabilities.pkgVersionRange')}
            </th>
            <th scope="col" className="px-3.5 py-2.5">
              {t('views.vulnerabilities.pkgFixedVersion')}
            </th>
            <th scope="col" className="px-3.5 py-2.5">
              {t('views.vulnerabilities.pkgIdentifier')}
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {packages.map((pkg, idx) => {
            const rowKey = pkg.id || `${pkg.vendorNorm}-${pkg.productNorm}-${idx}`;
            const identifier = pkg.purl || pkg.cpe;
            const rangeText = formatVersionRange(
              pkg,
              t('views.vulnerabilities.allVersions'),
            );

            return (
              <tr
                key={rowKey}
                className="transition-colors hover:bg-slate-800/35"
              >
                <td className="px-3.5 py-2.5 font-medium text-slate-200">
                  {pkg.vendorNorm || '—'}
                </td>
                <td className="px-3.5 py-2.5">
                  <span className="inline-flex items-center gap-1.5 font-medium text-slate-100">
                    <Package className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                    {pkg.productNorm || '—'}
                  </span>
                </td>
                {!compact && (
                  <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-400">
                    {pkg.ecosystem || '—'}
                  </td>
                )}
                <td className="px-3.5 py-2.5 font-mono text-[11px] text-amber-200">
                  {rangeText}
                </td>
                <td className="px-3.5 py-2.5">
                  {pkg.fixedVersion ? (
                    <span className="inline-flex rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
                      {pkg.fixedVersion}
                    </span>
                  ) : (
                    <span className="text-slate-500">—</span>
                  )}
                </td>
                <td className="px-3.5 py-2.5">
                  {identifier ? (
                    <div className="flex items-center gap-1.5">
                      <code
                        title={identifier}
                        className="max-w-[240px] truncate rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                      >
                        {identifier}
                      </code>
                      <button
                        type="button"
                        onClick={() => void handleCopy(rowKey, identifier)}
                        aria-label={t('common.copy')}
                        className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
                      >
                        {copiedId === rowKey ? (
                          <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                  ) : (
                    <span className="text-slate-500">—</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default AffectedPackagesTable;
