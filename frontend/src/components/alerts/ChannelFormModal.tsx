'use client';

import { useState, type FormEvent } from 'react';
import { AlertTriangle, Lock, X } from 'lucide-react';
import { useI18n, type TranslationKey } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import type { NotificationChannel } from '@/lib/gen/v2/alert';
import { ChannelType } from '@/lib/gen/v2/common';

export const CHANNEL_TYPE_OPTIONS: {
  type: ChannelType;
  labelKey: TranslationKey;
}[] = [
  { type: ChannelType.CHANNEL_TYPE_EMAIL, labelKey: 'channelType.CHANNEL_TYPE_EMAIL' },
  { type: ChannelType.CHANNEL_TYPE_SLACK, labelKey: 'channelType.CHANNEL_TYPE_SLACK' },
  { type: ChannelType.CHANNEL_TYPE_TEAMS, labelKey: 'channelType.CHANNEL_TYPE_TEAMS' },
  { type: ChannelType.CHANNEL_TYPE_DISCORD, labelKey: 'channelType.CHANNEL_TYPE_DISCORD' },
  { type: ChannelType.CHANNEL_TYPE_WEBHOOK, labelKey: 'channelType.CHANNEL_TYPE_WEBHOOK' },
];

export function getChannelTypeLabelKey(type?: ChannelType): TranslationKey {
  const found = CHANNEL_TYPE_OPTIONS.find((item) => item.type === type);
  return found ? found.labelKey : 'channelType.CHANNEL_TYPE_UNSPECIFIED';
}

function readConfigString(
  config: Record<string, unknown> | undefined,
  ...keys: string[]
): string {
  if (!config) return '';
  for (const key of keys) {
    const val = config[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val;
    }
    if (typeof val === 'number') {
      return String(val);
    }
  }
  return '';
}

function readEmailRecipients(
  config: Record<string, unknown> | undefined,
): string {
  if (!config) return '';
  const raw = config.recipients ?? config.to;
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item).trim()).filter(Boolean).join(', ');
  }
  if (typeof raw === 'string') {
    return raw;
  }
  return '';
}

function parseRecipients(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[,;\s]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export interface ChannelFormModalProps {
  teamId: string;
  editingChannel: NotificationChannel | null;
  onClose: () => void;
  onSaved: (channel: NotificationChannel, isEdit: boolean) => void;
}

export function ChannelFormModal({
  teamId,
  editingChannel,
  onClose,
  onSaved,
}: ChannelFormModalProps) {
  const { t } = useI18n();
  const isEdit = Boolean(editingChannel);
  const existingConfig = editingChannel?.config;

  const [name, setName] = useState(editingChannel?.name ?? '');
  const [channelType, setChannelType] = useState<ChannelType>(
    editingChannel?.channelType &&
      editingChannel.channelType !== ChannelType.CHANNEL_TYPE_UNSPECIFIED
      ? editingChannel.channelType
      : ChannelType.CHANNEL_TYPE_SLACK,
  );
  const [enabled, setEnabled] = useState(editingChannel?.enabled ?? true);

  // Email (SMTP) fields
  const [emailRecipients, setEmailRecipients] = useState(
    readEmailRecipients(existingConfig),
  );
  const [smtpHost, setSmtpHost] = useState(
    readConfigString(existingConfig, 'smtp_host', 'host'),
  );
  const [smtpPort, setSmtpPort] = useState(
    readConfigString(existingConfig, 'smtp_port', 'port'),
  );
  const [smtpUser, setSmtpUser] = useState(
    readConfigString(existingConfig, 'smtp_user', 'username'),
  );
  const [smtpPassword, setSmtpPassword] = useState('');
  const [fromAddress, setFromAddress] = useState(
    readConfigString(existingConfig, 'from_address', 'from'),
  );
  const [encryption, setEncryption] = useState(
    readConfigString(existingConfig, 'encryption') || 'starttls',
  );

  // Slack fields
  const [slackWebhookUrl, setSlackWebhookUrl] = useState(
    editingChannel?.channelType === ChannelType.CHANNEL_TYPE_SLACK
      ? readConfigString(existingConfig, 'webhook_url', 'url')
      : '',
  );
  const [slackChannel, setSlackChannel] = useState(
    readConfigString(existingConfig, 'channel'),
  );

  // Microsoft Teams fields
  const [teamsWebhookUrl, setTeamsWebhookUrl] = useState(
    editingChannel?.channelType === ChannelType.CHANNEL_TYPE_TEAMS
      ? readConfigString(existingConfig, 'webhook_url', 'url')
      : '',
  );

  // Discord fields
  const [discordWebhookUrl, setDiscordWebhookUrl] = useState(
    editingChannel?.channelType === ChannelType.CHANNEL_TYPE_DISCORD
      ? readConfigString(existingConfig, 'webhook_url', 'url')
      : '',
  );
  const [discordUsername, setDiscordUsername] = useState(
    readConfigString(existingConfig, 'username'),
  );

  // Generic Webhook fields
  const [webhookUrl, setWebhookUrl] = useState(
    editingChannel?.channelType === ChannelType.CHANNEL_TYPE_WEBHOOK
      ? readConfigString(existingConfig, 'url', 'webhook_url')
      : '',
  );
  const [webhookSecret, setWebhookSecret] = useState('');

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const buildConfig = (): Record<string, unknown> | null => {
    switch (channelType) {
      case ChannelType.CHANNEL_TYPE_EMAIL: {
        const recipients = parseRecipients(emailRecipients);
        if (recipients.length === 0) {
          setError(t('views.teamAlerts.emailRecipientsRequired'));
          return null;
        }
        const cfg: Record<string, unknown> = { recipients };
        if (smtpHost.trim()) cfg.smtp_host = smtpHost.trim();
        if (smtpPort.trim()) {
          const parsedPort = Number.parseInt(smtpPort.trim(), 10);
          if (!Number.isNaN(parsedPort) && parsedPort > 0) {
            cfg.smtp_port = parsedPort;
          }
        }
        if (smtpUser.trim()) cfg.smtp_user = smtpUser.trim();
        if (smtpPassword.trim()) cfg.smtp_password = smtpPassword.trim();
        if (fromAddress.trim()) cfg.from_address = fromAddress.trim();
        if (encryption) cfg.encryption = encryption;
        return cfg;
      }

      case ChannelType.CHANNEL_TYPE_SLACK: {
        if (!slackWebhookUrl.trim()) {
          setError(t('views.teamAlerts.webhookUrlRequired'));
          return null;
        }
        const cfg: Record<string, unknown> = {
          webhook_url: slackWebhookUrl.trim(),
        };
        if (slackChannel.trim()) cfg.channel = slackChannel.trim();
        return cfg;
      }

      case ChannelType.CHANNEL_TYPE_TEAMS: {
        if (!teamsWebhookUrl.trim()) {
          setError(t('views.teamAlerts.webhookUrlRequired'));
          return null;
        }
        return { webhook_url: teamsWebhookUrl.trim() };
      }

      case ChannelType.CHANNEL_TYPE_DISCORD: {
        if (!discordWebhookUrl.trim()) {
          setError(t('views.teamAlerts.webhookUrlRequired'));
          return null;
        }
        const cfg: Record<string, unknown> = {
          webhook_url: discordWebhookUrl.trim(),
        };
        if (discordUsername.trim()) cfg.username = discordUsername.trim();
        return cfg;
      }

      case ChannelType.CHANNEL_TYPE_WEBHOOK: {
        if (!webhookUrl.trim()) {
          setError(t('views.teamAlerts.webhookUrlRequired'));
          return null;
        }
        const cfg: Record<string, unknown> = {
          url: webhookUrl.trim(),
        };
        if (webhookSecret.trim()) cfg.secret = webhookSecret.trim();
        return cfg;
      }

      default:
        return {};
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setError(t('views.teamAlerts.channelNameRequired'));
      return;
    }

    const config = buildConfig();
    if (!config) {
      return;
    }

    setSaving(true);
    try {
      if (editingChannel) {
        const res = await apiClient.alerts.updateChannel({
          teamId,
          id: editingChannel.id,
          name: trimmedName,
          config,
          enabled,
        });
        const updated = res.channel ?? {
          ...editingChannel,
          name: trimmedName,
          config,
          enabled,
        };
        onSaved(updated, true);
      } else {
        const res = await apiClient.alerts.createChannel({
          teamId,
          name: trimmedName,
          channelType,
          config,
          enabled,
        });
        const created: NotificationChannel = res.channel ?? {
          id: '',
          teamId,
          name: trimmedName,
          channelType,
          config,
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
      aria-labelledby="channel-form-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
    >
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-5 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2
            id="channel-form-modal-title"
            className="text-base font-semibold text-slate-100"
          >
            {isEdit
              ? t('views.teamAlerts.editChannel')
              : t('views.teamAlerts.addChannel')}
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
                htmlFor="channel-form-name"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.teamAlerts.channelNameLabel')} *
              </label>
              <input
                id="channel-form-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('views.teamAlerts.channelNamePlaceholder')}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="channel-form-type"
                className="mb-1 block text-xs font-medium text-slate-200"
              >
                {t('views.teamAlerts.channelTypeLabel')}
              </label>
              <select
                id="channel-form-type"
                value={channelType}
                disabled={isEdit}
                onChange={(e) => {
                  setChannelType(e.target.value as ChannelType);
                  setError(null);
                }}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
              >
                {CHANNEL_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.type} value={opt.type}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Dynamic Fields per Channel Type */}
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            {channelType === ChannelType.CHANNEL_TYPE_EMAIL && (
              <>
                <div>
                  <label
                    htmlFor="channel-email-recipients"
                    className="mb-1 block text-xs font-medium text-slate-200"
                  >
                    {t('views.teamAlerts.emailRecipientsLabel')} *
                  </label>
                  <input
                    id="channel-email-recipients"
                    type="text"
                    required
                    value={emailRecipients}
                    onChange={(e) => setEmailRecipients(e.target.value)}
                    placeholder={t('views.teamAlerts.emailRecipientsPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <p className="pt-1 text-[11px] font-semibold tracking-wide text-slate-400 uppercase">
                  {t('views.teamAlerts.emailSmtpSection')}
                </p>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="channel-smtp-host"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailSmtpHostLabel')}
                    </label>
                    <input
                      id="channel-smtp-host"
                      type="text"
                      value={smtpHost}
                      onChange={(e) => setSmtpHost(e.target.value)}
                      placeholder={t('views.teamAlerts.emailSmtpHostPlaceholder')}
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="channel-smtp-port"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailSmtpPortLabel')}
                    </label>
                    <input
                      id="channel-smtp-port"
                      type="number"
                      value={smtpPort}
                      onChange={(e) => setSmtpPort(e.target.value)}
                      placeholder={t('views.teamAlerts.emailSmtpPortPlaceholder')}
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="channel-smtp-user"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailSmtpUserLabel')}
                    </label>
                    <input
                      id="channel-smtp-user"
                      type="text"
                      value={smtpUser}
                      onChange={(e) => setSmtpUser(e.target.value)}
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="channel-smtp-password"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailSmtpPasswordLabel')}
                    </label>
                    <input
                      id="channel-smtp-password"
                      type="password"
                      value={smtpPassword}
                      onChange={(e) => setSmtpPassword(e.target.value)}
                      placeholder={
                        isEdit
                          ? t('views.teamAlerts.keepExistingSecretHint')
                          : ''
                      }
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="channel-smtp-from"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailFromLabel')}
                    </label>
                    <input
                      id="channel-smtp-from"
                      type="email"
                      value={fromAddress}
                      onChange={(e) => setFromAddress(e.target.value)}
                      placeholder={t('views.teamAlerts.emailFromPlaceholder')}
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="channel-smtp-encryption"
                      className="mb-1 block text-[11px] font-medium text-slate-300"
                    >
                      {t('views.teamAlerts.emailEncryptionLabel')}
                    </label>
                    <select
                      id="channel-smtp-encryption"
                      value={encryption}
                      onChange={(e) => setEncryption(e.target.value)}
                      className="w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                    >
                      <option value="starttls">
                        {t('views.teamAlerts.encryptionStarttls')}
                      </option>
                      <option value="tls">
                        {t('views.teamAlerts.encryptionTls')}
                      </option>
                      <option value="none">
                        {t('views.teamAlerts.encryptionNone')}
                      </option>
                    </select>
                  </div>
                </div>
              </>
            )}

            {channelType === ChannelType.CHANNEL_TYPE_SLACK && (
              <>
                <div>
                  <label
                    htmlFor="channel-slack-webhook"
                    className="mb-1 block text-xs font-medium text-slate-200"
                  >
                    {t('views.teamAlerts.slackWebhookLabel')} *
                  </label>
                  <input
                    id="channel-slack-webhook"
                    type="url"
                    required
                    value={slackWebhookUrl}
                    onChange={(e) => setSlackWebhookUrl(e.target.value)}
                    placeholder={t('views.teamAlerts.slackWebhookPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="channel-slack-override"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.slackChannelOverrideLabel')}
                  </label>
                  <input
                    id="channel-slack-override"
                    type="text"
                    value={slackChannel}
                    onChange={(e) => setSlackChannel(e.target.value)}
                    placeholder={t(
                      'views.teamAlerts.slackChannelOverridePlaceholder',
                    )}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            {channelType === ChannelType.CHANNEL_TYPE_TEAMS && (
              <div>
                <label
                  htmlFor="channel-teams-webhook"
                  className="mb-1 block text-xs font-medium text-slate-200"
                >
                  {t('views.teamAlerts.teamsWebhookLabel')} *
                </label>
                <input
                  id="channel-teams-webhook"
                  type="url"
                  required
                  value={teamsWebhookUrl}
                  onChange={(e) => setTeamsWebhookUrl(e.target.value)}
                  placeholder={t('views.teamAlerts.teamsWebhookPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {channelType === ChannelType.CHANNEL_TYPE_DISCORD && (
              <>
                <div>
                  <label
                    htmlFor="channel-discord-webhook"
                    className="mb-1 block text-xs font-medium text-slate-200"
                  >
                    {t('views.teamAlerts.discordWebhookLabel')} *
                  </label>
                  <input
                    id="channel-discord-webhook"
                    type="url"
                    required
                    value={discordWebhookUrl}
                    onChange={(e) => setDiscordWebhookUrl(e.target.value)}
                    placeholder={t('views.teamAlerts.discordWebhookPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="channel-discord-username"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.discordUsernameLabel')}
                  </label>
                  <input
                    id="channel-discord-username"
                    type="text"
                    value={discordUsername}
                    onChange={(e) => setDiscordUsername(e.target.value)}
                    placeholder={t('views.teamAlerts.discordUsernamePlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            {channelType === ChannelType.CHANNEL_TYPE_WEBHOOK && (
              <>
                <div>
                  <label
                    htmlFor="channel-webhook-url"
                    className="mb-1 block text-xs font-medium text-slate-200"
                  >
                    {t('views.teamAlerts.webhookUrlLabel')} *
                  </label>
                  <input
                    id="channel-webhook-url"
                    type="url"
                    required
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder={t('views.teamAlerts.webhookUrlPlaceholder')}
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="channel-webhook-secret"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    {t('views.teamAlerts.webhookSecretLabel')}
                  </label>
                  <input
                    id="channel-webhook-secret"
                    type="password"
                    value={webhookSecret}
                    onChange={(e) => setWebhookSecret(e.target.value)}
                    placeholder={
                      isEdit
                        ? t('views.teamAlerts.keepExistingSecretHint')
                        : t('views.teamAlerts.webhookSecretPlaceholder')
                    }
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                  <p className="mt-1.5 flex items-start gap-1.5 text-[11px] text-cyan-300/90">
                    <Lock className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{t('views.teamAlerts.webhookHmacHint')}</span>
                  </p>
                </div>
              </>
            )}
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 accent-cyan-500"
            />
            <span>{t('views.teamAlerts.channelEnabledLabel')}</span>
          </label>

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

export default ChannelFormModal;
