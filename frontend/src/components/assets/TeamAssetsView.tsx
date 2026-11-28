'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FileUp,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';
import { parseCount } from '@/components/intel/format';
import { Pagination } from '@/components/intel/Pagination';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from '@/components/intel/StatePanels';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { Asset } from '@/lib/gen/v2/asset';
import type { PageResponse } from '@/lib/gen/v2/common';
import { selectTeam } from '@/lib/slices/team';
import { useAppDispatch, useAppSelector } from '@/lib/store';
import {
  ASSET_TYPE_OPTIONS,
  AssetFormModal,
  getAssetTypeLabelKey,
} from './AssetFormModal';
import { AssetImportPanel } from './AssetImportPanel';
import { TeamExposuresPanel } from './TeamExposuresPanel';

type ActiveTab = 'inventory' | 'exposures';

export interface TeamAssetsViewProps {
  routeSlug?: string;
}

function readTeamSlugFromLocation(): string {
  if (typeof window === 'undefined') {
    return '';
  }
  const match = /^\/teams\/([^/]+)\/assets\/?$/.exec(window.location.pathname);
  if (!match?.[1]) {
    return '';
  }
  try {
    return decodeURIComponent(match[1]).trim();
  } catch {
    return match[1].trim();
  }
}

export function TeamAssetsView({ routeSlug }: TeamAssetsViewProps) {
  const { t } = useI18n();
  const dispatch = useAppDispatch();
  const { teams, activeTeamId, activeTeamSlug, activeTeamName } =
    useAppSelector((state) => state.team);
  const timezone = useAppSelector((state) => state.ui.timezone);
  const effectiveRouteSlug = readTeamSlugFromLocation() || routeSlug;

  const resolvedTeam = useMemo(() => {
    const decodedSlug = effectiveRouteSlug
      ? decodeURIComponent(effectiveRouteSlug)
      : '';
    if (decodedSlug && decodedSlug !== 'default') {
      const bySlug = teams.find((item) => item.teamSlug === decodedSlug);
      if (bySlug) {
        return bySlug;
      }
    }
    if (activeTeamId) {
      const byId = teams.find((item) => item.teamId === activeTeamId);
      if (byId) {
        return byId;
      }
      return {
        teamId: activeTeamId,
        teamSlug: activeTeamSlug ?? decodedSlug ?? 'default',
        teamName: activeTeamName ?? activeTeamSlug ?? decodedSlug ?? 'Team',
      };
    }
    return teams[0] ?? null;
  }, [effectiveRouteSlug, teams, activeTeamId, activeTeamSlug, activeTeamName]);

  useEffect(() => {
    if (
      resolvedTeam &&
      resolvedTeam.teamId !== activeTeamId &&
      teams.some((item) => item.teamId === resolvedTeam.teamId)
    ) {
      dispatch(selectTeam(resolvedTeam.teamId));
    }
  }, [resolvedTeam, activeTeamId, teams, dispatch]);

  const teamId = resolvedTeam?.teamId ?? null;
  const teamLabel = resolvedTeam?.teamName || resolvedTeam?.teamSlug || '';

  const [activeTab, setActiveTab] = useState<ActiveTab>('inventory');
  const [showImporter, setShowImporter] = useState(false);

  // Inventory filters & state
  const [searchQuery, setSearchQuery] = useState('');
  const [assetTypeFilter, setAssetTypeFilter] = useState('');
  const [page, setPage] = useState(1);

  const [assets, setAssets] = useState<Asset[]>([]);
  const [pageInfo, setPageInfo] = useState<PageResponse | undefined>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [deletingAsset, setDeletingAsset] = useState<Asset | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exposureRefreshSignal, setExposureRefreshSignal] = useState(0);
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const loadAssets = useCallback(async () => {
    if (!teamId) {
      setAssets([]);
      setPageInfo(undefined);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.assets.list({
        teamId,
        query: searchQuery.trim() || undefined,
        assetType: assetTypeFilter || undefined,
        page: { page, pageSize: 20 },
      });
      setAssets(res.assets ?? []);
      setPageInfo(res.page);
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : t('errors.unexpected'),
      );
    } finally {
      setLoading(false);
    }
  }, [teamId, searchQuery, assetTypeFilter, page, t]);

  useEffect(() => {
    void loadAssets();
  }, [loadAssets]);

  const handleCopyIdentifier = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // Ignore clipboard failures.
    }
  };

  const handleAssetSaved = async (asset: Asset, isEdit: boolean) => {
    setModalOpen(false);
    setEditingAsset(null);
    setFeedback({
      type: 'success',
      message: isEdit
        ? t('views.teamAssets.assetUpdated', { name: asset.name })
        : t('views.teamAssets.assetCreated', { name: asset.name }),
    });
    setExposureRefreshSignal((n) => n + 1);
    await loadAssets();
  };

  const handleConfirmDelete = async () => {
    if (!teamId || !deletingAsset) {
      return;
    }
    setDeleting(true);
    setFeedback(null);
    try {
      await apiClient.assets.delete(teamId, deletingAsset.id);
      const deletedName = deletingAsset.name;
      setDeletingAsset(null);
      setFeedback({
        type: 'success',
        message: t('views.teamAssets.assetDeleted', { name: deletedName }),
      });
      setExposureRefreshSignal((n) => n + 1);
      await loadAssets();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : t('errors.unexpected'),
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleImported = async () => {
    setExposureRefreshSignal((n) => n + 1);
    await loadAssets();
  };

  if (!teamId) {
    return (
      <div className="space-y-4">
        <header>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            {t('views.teamAssets.title')}
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {t('views.teamAssets.subtitle')}
          </p>
        </header>
        <EmptyPanel
          title={t('views.teamAssets.noTeamTitle')}
          description={t('views.teamAssets.noTeamDescription')}
        />
      </div>
    );
  }

  const assetTotal = pageInfo ? parseCount(pageInfo.totalCount) : assets.length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-bold tracking-tight text-slate-100">
              {t('views.teamAssets.title')}
            </h1>
            {teamLabel && (
              <span className="rounded-md border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-xs font-medium text-sky-200">
                {teamLabel}
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            {t('views.teamAssets.subtitle')}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setActiveTab('inventory');
              setShowImporter((prev) => !prev);
            }}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
              showImporter
                ? 'border-cyan-400 bg-cyan-500/25 text-cyan-100'
                : 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25'
            }`}
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('views.teamAssets.importAssets')}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setEditingAsset(null);
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('views.teamAssets.addAsset')}</span>
          </button>
        </div>
      </header>

      {/* Primary View Tabs: Asset Inventory vs Team Exposures */}
      <div
        role="tablist"
        aria-label={t('views.teamAssets.title')}
        className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'inventory'}
          onClick={() => setActiveTab('inventory')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'inventory'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <Server className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAssets.inventoryTab')}</span>
          <span className="rounded-full bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
            {assetTotal}
          </span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'exposures'}
          onClick={() => setActiveTab('exposures')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'exposures'
              ? 'border-rose-500/50 bg-rose-500/15 text-rose-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.teamAssets.exposuresTab')}</span>
        </button>
      </div>

      {/* Feedback Banner */}
      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/45 bg-emerald-950/30 text-emerald-100'
              : 'border-rose-500/45 bg-rose-950/30 text-rose-100'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.type === 'success' ? (
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-emerald-400"
                aria-hidden="true"
              />
            ) : (
              <XCircle
                className="h-4 w-4 shrink-0 text-rose-400"
                aria-hidden="true"
              />
            )}
            <span>{feedback.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-[11px] opacity-80 hover:opacity-100"
          >
            {t('common.close')}
          </button>
        </div>
      )}

      {/* Tab Content */}
      {activeTab === 'inventory' ? (
        <div className="space-y-5">
          {showImporter && (
            <AssetImportPanel
              teamId={teamId}
              onImported={() => void handleImported()}
              onInspectExposures={() => setActiveTab('exposures')}
              onClose={() => setShowImporter(false)}
            />
          )}

          {/* Inventory Search & Filter Toolbar */}
          <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <div className="min-w-[220px] flex-1">
              <label
                htmlFor="assets-search-input"
                className="mb-1 block text-[11px] font-medium text-slate-400"
              >
                {t('common.search')}
              </label>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  id="assets-search-input"
                  type="search"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setPage(1);
                  }}
                  placeholder={t('views.teamAssets.searchAssetsPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="min-w-[160px]">
              <label
                htmlFor="assets-type-filter"
                className="mb-1 block text-[11px] font-medium text-slate-400"
              >
                {t('views.teamAssets.assetTypeFilter')}
              </label>
              <select
                id="assets-type-filter"
                value={assetTypeFilter}
                onChange={(e) => {
                  setAssetTypeFilter(e.target.value);
                  setPage(1);
                }}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">{t('common.all')}</option>
                {ASSET_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={() => void loadAssets()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{t('common.refresh')}</span>
            </button>
          </div>

          {/* Assets Table */}
          {loading ? (
            <LoadingPanel rows={5} />
          ) : error ? (
            <ErrorPanel message={error} onRetry={() => void loadAssets()} />
          ) : assets.length === 0 ? (
            <EmptyPanel
              title={t('views.teamAssets.emptyAssetsTitle')}
              description={t('views.teamAssets.emptyAssetsDesc')}
              action={
                <div className="flex flex-wrap items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowImporter(true)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
                  >
                    <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('views.teamAssets.importAssets')}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEditingAsset(null);
                      setModalOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('views.teamAssets.addAsset')}</span>
                  </button>
                </div>
              }
            />
          ) : (
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                  <thead className="bg-slate-900/95 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                    <tr>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colName')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colType')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colVendorProduct')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colVersion')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colIdentifiers')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colKeywords')}
                      </th>
                      <th scope="col" className="px-4 py-2.5">
                        {t('views.teamAssets.colSourceFormat')}
                      </th>
                      <th scope="col" className="px-4 py-2.5 text-right">
                        {t('common.actions')}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {assets.map((asset) => {
                      const typeKey = getAssetTypeLabelKey(asset.assetType);
                      const identifier = asset.purl || asset.cpe;

                      return (
                        <tr
                          key={asset.id}
                          className="transition-colors hover:bg-slate-800/35"
                        >
                          <td className="px-4 py-3 font-medium text-slate-100">
                            {asset.name}
                          </td>
                          <td className="px-4 py-3">
                            <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[10px] font-medium text-slate-300">
                              {typeKey ? t(typeKey) : asset.assetType || '—'}
                            </span>
                          </td>
                          <td className="px-4 py-3 font-mono text-[11px] text-slate-200">
                            {asset.vendorNorm || asset.productNorm
                              ? `${asset.vendorNorm || '*'} / ${asset.productNorm || '*'}`
                              : '—'}
                          </td>
                          <td className="px-4 py-3 font-mono text-[11px] text-cyan-300">
                            {asset.version || '—'}
                          </td>
                          <td className="px-4 py-3">
                            {identifier ? (
                              <div className="flex items-center gap-1.5">
                                <code
                                  title={identifier}
                                  className="max-w-[200px] truncate rounded bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                >
                                  {identifier}
                                </code>
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleCopyIdentifier(
                                      asset.id,
                                      identifier,
                                    )
                                  }
                                  aria-label={t('common.copy')}
                                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                                >
                                  {copiedId === asset.id ? (
                                    <Check
                                      className="h-3 w-3 text-emerald-400"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                  )}
                                </button>
                              </div>
                            ) : (
                              <span className="text-slate-500">—</span>
                            )}
                          </td>
                          <td className="px-4 py-3">
                            {asset.keywords && asset.keywords.length > 0 ? (
                              <div className="flex flex-wrap gap-1">
                                {asset.keywords.map((kw) => (
                                  <span
                                    key={kw}
                                    className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 text-[10px] text-slate-300"
                                  >
                                    {kw}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <span className="text-slate-500">—</span>
                            )}
                          </td>
                          <td className="px-4 py-3">
                            <span className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                              {asset.sourceFormat || 'manual'}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingAsset(asset);
                                  setModalOpen(true);
                                }}
                                aria-label={`${t('common.edit')} ${asset.name}`}
                                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100"
                              >
                                <Pencil className="h-3 w-3" aria-hidden="true" />
                                <span>{t('common.edit')}</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeletingAsset(asset)}
                                aria-label={`${t('common.delete')} ${asset.name}`}
                                className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                              >
                                <Trash2 className="h-3 w-3" aria-hidden="true" />
                                <span>{t('common.delete')}</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {pageInfo && (
                <Pagination
                  page={page}
                  pageInfo={pageInfo}
                  onPageChange={setPage}
                  disabled={loading}
                />
              )}
            </div>
          )}
        </div>
      ) : (
        <TeamExposuresPanel
          teamId={teamId}
          timezone={timezone}
          refreshSignal={exposureRefreshSignal}
        />
      )}

      {/* Create / Edit Asset Modal */}
      {modalOpen && (
        <AssetFormModal
          teamId={teamId}
          editingAsset={editingAsset}
          onClose={() => {
            setModalOpen(false);
            setEditingAsset(null);
          }}
          onSaved={(asset, isEdit) => void handleAssetSaved(asset, isEdit)}
        />
      )}

      {/* Delete Confirmation Modal */}
      {deletingAsset && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-asset-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
            <h2
              id="delete-asset-modal-title"
              className="text-base font-semibold text-slate-100"
            >
              {t('views.teamAssets.deleteAsset')}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              {t('views.teamAssets.deleteAssetConfirm', {
                name: deletingAsset.name,
              })}
            </p>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeletingAsset(null)}
                className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
                className="rounded-md border border-rose-500/60 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 disabled:opacity-50"
              >
                {t('common.delete')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default TeamAssetsView;
