'use client';

import { useState, type FormEvent } from 'react';
import { AlertTriangle, Bell, Clock, X } from 'lucide-react';
import {
  getRegionTranslationKey,
  getSeverityTranslationKey,
  REGION_OPTIONS,
  SEVERITY_FILTER_OPTIONS,
} from '@/components/intel/format';
import { useI18n } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type {
  AlertRule,
  AlertRuleConditions,
  NotificationChannel,
} from '@/lib/gen/v2/alert';
import {
  DeliveryMode,
  MatchConfidence,
  Severity,
} from '@/lib/gen/v2/common';
import { COMMON_TIMEZONES } from '@/lib/slices/ui';
import { getChannelTypeLabelKey } from './ChannelFormModal';

function parseSourceSlugs(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim().toLowerCase();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export interface AlertRuleModalProps {
  teamId: string;
  defaultTimezone: string;
  channels: NotificationChannel[];
  editingRule: AlertRule | null;
  onClose: () => void;
  onSaved: (rule: AlertRule, isEdit: boolean) => void;
}

export function AlertRuleModal({
  teamId,
  defaultTimezone,
  channels,
  editingRule,
  onClose,
  onSaved,
}: AlertRuleModalProps) {
  const { t } = useI18n();
  const isEdit = Boolean(editingRule);
  const existingCond = editingRule?.conditions;

  const [name, setName] = useState(editingRule?.name ?? '');
  const [enabled, setEnabled] = useState(editingRule?.enabled ?? true);

  // Conditions
  const [matchTeamAssets, setMatchTeamAssets] = useState(
    existingCond?.matchTeamAssets ?? true,
  );
  const [minMatchConfidence, setMinMatchConfidence] = useState<MatchConfidence>(
    existingCond?.minMatchConfidence &&
      existingCond.minMatchConfidence !==
        MatchConfidence.MATCH_CONFIDENCE_UNSPECIFIED
      ? existingCond.minMatchConfidence
      : MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
  );
  const [minSeverity, setMinSeverity] = useState<Severity>(
    existingCond?.minSeverity &&
      existingCond.minSeverity !== Severity.SEVERITY_UNSPECIFIED
      ? existingCond.minSeverity
      : Severity.SEVERITY_HIGH,
  );
  const [kevOnly, setKevOnly] = useState(existingCond?.kevOnly ?? false);
  const [includePreCve, setIncludePreCve] = useState(
    existingCond?.includePreCve ?? true,
  );
  const [regions, setRegions] = useState<string[]>(existingCond?.regions ?? []);
  const [sourceSlugsText, setSourceSlugsText] = useState(
    existingCond?.sourceSlugs?.join(', ') ?? '',
  );

  // Channels
  const [channelIds, setChannelIds] = useState<string[]>(
    editingRule?.channelIds ?? [],
  );

  // Delivery schedule
  const [deliveryMode, setDeliveryMode] = useState<DeliveryMode>(
    editingRule?.deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST
      ? DeliveryMode.DELIVERY_MODE_DIGEST
      : DeliveryMode.DELIVERY_MODE_IMMEDIATE,
  );
  const [digestCron, setDigestCron] = useState(
    editingRule?.digestCron || '0 9 * * *',
  );
  const [timezone, setTimezone] = useState(
    editingRule?.timezone || defaultTimezone || 'UTC',
  );

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const timezoneOptions = Array.from(
    new Set([timezone, defaultTimezone, ...COMMON_TIMEZONES].filter(Boolean)),
  );

  const toggleRegion = (code: string) => {
    setRegions((prev) =>
      prev.includes(code) ? prev.filter((r) => r !== code) : [...prev, code],
    );
  };

  const toggleChannel = (id: string) => {
    setChannelIds((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setError(t('views.teamAlerts.ruleNameRequired'));
      return;
    }

    const conditions: AlertRuleConditions = {
      matchTeamAssets,
      minMatchConfidence: matchTeamAssets
        ? minMatchConfidence
        : MatchConfidence.MATCH_CONFIDENCE_UNSPECIFIED,
      minSeverity,
      kevOnly,
      regions,
      sourceSlugs: parseSourceSlugs(sourceSlugsText),
      includePreCve,
    };

    const effectiveCron =
      deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST
        ? digestCron.trim() || '0 9 * * *'
        : '';

    setSaving(true);
    try {
      if (editingRule) {
        const res = await apiClient.alerts.updateRule({
          teamId,
          id: editingRule.id,
          name: trimmedName,
          conditions,
          channelIds,
          replaceChannelIds: true,
          deliveryMode,
          digestCron: effectiveCron,
          timezone,
          enabled,
        });
        const updated = res.rule ?? {
          ...editingRule,
          name: trimmedName,
          conditions,
          channelIds,
          deliveryMode,
          digestCron: effectiveCron,
          timezone,
          enabled,
        };
        onSaved(updated, true);
      } else {
        const res = await apiClient.alerts.createRule({
          teamId,
          name: trimmedName,
          conditions,
          channelIds,
          deliveryMode,
          digestCron: effectiveCron,
          timezone,
          enabled,
        });
        const created: AlertRule = res.rule ?? {
          id: '',
          teamId,
          name: trimmedName,
          conditions,
          channelIds,
          deliveryMode,
          digestCron: effectiveCron,
          timezone,
          enabled,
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
      aria-labelledby="alert-rule-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2
            id="alert-rule-modal-title"
            className="text-base font-semibold text-slate-100"
          >
            {isEdit
              ? t('views.teamAlerts.editRule')
              : t('views.teamAlerts.addRule')}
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

        <form onSubmit={handleSubmit} className="mt-4 space-y-5" noValidate>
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

          {/* Name & Enabled */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <label
                htmlFor="alert-rule-name"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.teamAlerts.ruleNameLabel')} *
              </label>
              <input
                id="alert-rule-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('views.teamAlerts.ruleNamePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
              />
              <span>{t('views.teamAlerts.ruleEnabledLabel')}</span>
            </label>
          </div>

          {/* Conditions */}
          <fieldset className="space-y-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <legend className="px-1 text-xs font-semibold text-cyan-300">
              {t('views.teamAlerts.ruleConditionsSection')}
            </legend>

            <div className="space-y-2.5">
              <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={matchTeamAssets}
                  onChange={(e) => setMatchTeamAssets(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
                />
                <span>
                  <span className="font-medium">
                    {t('views.teamAlerts.matchTeamAssetsLabel')}
                  </span>
                  <span className="mt-0.5 block text-[11px] text-slate-400">
                    {t('views.teamAlerts.matchTeamAssetsHint')}
                  </span>
                </span>
              </label>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {matchTeamAssets && (
                  <div>
                    <label
                      htmlFor="alert-rule-confidence"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.minMatchConfidenceLabel')}
                    </label>
                    <select
                      id="alert-rule-confidence"
                      value={minMatchConfidence}
                      onChange={(e) =>
                        setMinMatchConfidence(e.target.value as MatchConfidence)
                      }
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                    >
                      <option
                        value={
                          MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED
                        }
                      >
                        {t(
                          'matchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED',
                        )}
                      </option>
                      <option value={MatchConfidence.MATCH_CONFIDENCE_POTENTIAL}>
                        {t('matchConfidence.MATCH_CONFIDENCE_POTENTIAL')}
                      </option>
                    </select>
                  </div>
                )}

                <div>
                  <label
                    htmlFor="alert-rule-severity"
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.minSeverityLabel')}
                  </label>
                  <select
                    id="alert-rule-severity"
                    value={minSeverity}
                    onChange={(e) => setMinSeverity(e.target.value as Severity)}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {SEVERITY_FILTER_OPTIONS.map((sev) => (
                      <option key={sev} value={sev}>
                        {t(getSeverityTranslationKey(sev))}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4 pt-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    checked={kevOnly}
                    onChange={(e) => setKevOnly(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-red-500"
                  />
                  <span>{t('views.teamAlerts.kevOnlyLabel')}</span>
                </label>

                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    checked={includePreCve}
                    onChange={(e) => setIncludePreCve(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-fuchsia-500"
                  />
                  <span>{t('views.teamAlerts.includePreCveLabel')}</span>
                </label>
              </div>
            </div>

            {/* Regions multi-select */}
            <div>
              <p className="mb-1.5 text-[11px] font-medium text-slate-300">
                {t('views.teamAlerts.regionsLabel')}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {REGION_OPTIONS.map((code) => {
                  const selected = regions.includes(code);
                  const key = getRegionTranslationKey(code);
                  return (
                    <button
                      key={code}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => toggleRegion(code)}
                      className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-medium transition-colors ${
                        selected
                          ? 'border-cyan-500/60 bg-cyan-500/20 text-cyan-200'
                          : 'border-slate-700 bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {key ? t(key) : code}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Source Slugs */}
            <div>
              <label
                htmlFor="alert-rule-sources"
                className="mb-1 block text-[11px] font-medium text-slate-300"
              >
                {t('views.teamAlerts.sourceSlugsLabel')}
              </label>
              <input
                id="alert-rule-sources"
                type="text"
                value={sourceSlugsText}
                onChange={(e) => setSourceSlugsText(e.target.value)}
                placeholder={t('views.teamAlerts.sourceSlugsPlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </fieldset>

          {/* Bound Notification Channels */}
          <fieldset className="space-y-2.5 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <legend className="px-1 text-xs font-semibold text-cyan-300">
              {t('views.teamAlerts.boundChannelsSection')}
            </legend>

            {channels.length === 0 ? (
              <p className="text-xs text-slate-400">
                {t('views.teamAlerts.noChannelsForRuleHint')}
              </p>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {channels.map((ch) => {
                  const checked = channelIds.includes(ch.id);
                  return (
                    <label
                      key={ch.id}
                      className={`flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs transition-colors ${
                        checked
                          ? 'border-cyan-500/50 bg-cyan-500/10 text-slate-100'
                          : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <span className="flex items-center gap-2 truncate">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleChannel(ch.id)}
                          className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 accent-cyan-500"
                        />
                        <span className="truncate font-medium">{ch.name}</span>
                      </span>
                      <span className="shrink-0 font-mono text-[10px] text-slate-400">
                        {t(getChannelTypeLabelKey(ch.channelType))}
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </fieldset>

          {/* Delivery Mode & Digest Schedule */}
          <fieldset className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <legend className="px-1 text-xs font-semibold text-cyan-300">
              {t('views.teamAlerts.deliveryModeSection')}
            </legend>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                aria-pressed={
                  deliveryMode === DeliveryMode.DELIVERY_MODE_IMMEDIATE
                }
                onClick={() =>
                  setDeliveryMode(DeliveryMode.DELIVERY_MODE_IMMEDIATE)
                }
                className={`rounded-md border p-3 text-left transition-colors ${
                  deliveryMode === DeliveryMode.DELIVERY_MODE_IMMEDIATE
                    ? 'border-cyan-500/60 bg-cyan-500/15 text-slate-100'
                    : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold">
                  <Bell className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                  <span>{t('views.teamAlerts.deliveryImmediate')}</span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {t('views.teamAlerts.deliveryImmediateDesc')}
                </p>
              </button>

              <button
                type="button"
                aria-pressed={
                  deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST
                }
                onClick={() =>
                  setDeliveryMode(DeliveryMode.DELIVERY_MODE_DIGEST)
                }
                className={`rounded-md border p-3 text-left transition-colors ${
                  deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST
                    ? 'border-cyan-500/60 bg-cyan-500/15 text-slate-100'
                    : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold">
                  <Clock className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                  <span>{t('views.teamAlerts.deliveryDigest')}</span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {t('views.teamAlerts.deliveryDigestDesc')}
                </p>
              </button>
            </div>

            {deliveryMode === DeliveryMode.DELIVERY_MODE_DIGEST && (
              <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="alert-rule-cron"
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.digestCronLabel')}
                  </label>
                  <input
                    id="alert-rule-cron"
                    type="text"
                    value={digestCron}
                    onChange={(e) => setDigestCron(e.target.value)}
                    placeholder={t('views.teamAlerts.digestCronPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {[
                      {
                        cron: '0 9 * * *',
                        label: t('views.teamAlerts.digestPresetDaily'),
                      },
                      {
                        cron: '0 9,18 * * *',
                        label: t('views.teamAlerts.digestPresetTwiceDaily'),
                      },
                      {
                        cron: '0 9 * * 1',
                        label: t('views.teamAlerts.digestPresetWeekly'),
                      },
                    ].map((preset) => (
                      <button
                        key={preset.cron}
                        type="button"
                        onClick={() => setDigestCron(preset.cron)}
                        className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-200"
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="alert-rule-timezone"
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.digestTimezoneLabel')}
                  </label>
                  <select
                    id="alert-rule-timezone"
                    value={timezone}
                    onChange={(e) => setTimezone(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {timezoneOptions.map((tz) => (
                      <option key={tz} value={tz}>
                        {tz}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}
          </fieldset>

          <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md border border-cyan-500/60 bg-cyan-500/20 px-4 py-1.5 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
            >
              {isEdit ? t('common.save') : t('common.create')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default AlertRuleModal;
