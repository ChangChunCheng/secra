'use client';
import { useEffect, useState } from 'react';
import {
  useGetAvailableProvidersQuery,
  useGetMyChannelsQuery,
  useCreateChannelMutation,
  useUpdateChannelMutation,
  useDeleteChannelMutation,
  useTestChannelMutation,
  useGetMeQuery,
} from '@/lib/features/apiSlice';
import { Bell, Loader2, AlertCircle, CheckCircle2, Send, Trash2, Plus, Eye, EyeOff, ToggleLeft, ToggleRight, Settings, X, Save } from 'lucide-react';
import { useSelector } from 'react-redux';
import { RootState } from '@/lib/store';
import { useRouter } from 'next/navigation';
import type { NotificationProvider, NotificationChannel, ConfigField } from '@/lib/types';
import { maskWebhookURL } from '@/lib/utils';

export default function MyNotificationsPage() {
  const [mounted, setMounted] = useState(false);
  const router = useRouter();

  const { data: user, isLoading: userLoading, isError: userError, error: userApiError } = useGetMeQuery();
  const { data: providers, isLoading: providersLoading } = useGetAvailableProvidersQuery(undefined, { skip: !user });
  const { data: channels, isLoading: channelsLoading, refetch: refetchChannels } = useGetMyChannelsQuery(undefined, { skip: !user });

  const [createChannel, { isLoading: creating }] = useCreateChannelMutation();
  const [updateChannel, { isLoading: updatingChannel }] = useUpdateChannelMutation();
  const [deleteChannel] = useDeleteChannelMutation();
  const [testChannel, { isLoading: testing }] = useTestChannelMutation();

  const [expandedChannelId, setExpandedChannelId] = useState<string | null>(null);
  const [connectProviderId, setConnectProviderId] = useState<string | null>(null);
  const [channelConfigForms, setChannelConfigForms] = useState<Record<string, Record<string, unknown>>>({});
  const [newChannelConfig, setNewChannelConfig] = useState<Record<string, unknown>>({});
  const [showPasswords, setShowPasswords] = useState<Record<string, boolean>>({});
  const [successId, setSuccessId] = useState<string | null>(null);
  const [testSuccessId, setTestSuccessId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => { setMounted(true); }, []);

  useEffect(() => {
    if (mounted && !userLoading) {
      if (userError && (userApiError as any)?.status === 401) {
        router.push('/login');
      }
    }
  }, [mounted, userLoading, userError, userApiError, router]);

  // Initialize channel config forms
  useEffect(() => {
    if (channels) {
      const forms: Record<string, Record<string, unknown>> = {};
      channels.forEach((ch) => {
        forms[ch.id] = { ...ch.config };
      });
      setChannelConfigForms(forms);
    }
  }, [channels]);

  // Get connected provider IDs
  const connectedProviderIds = new Set(channels?.map((ch) => ch.provider_id) || []);
  const availableProviders = providers?.filter((p) => !connectedProviderIds.has(p.id)) || [];

  const handleToggleChannel = async (channel: NotificationChannel) => {
    try {
      await updateChannel({ id: channel.id, enabled: !channel.enabled }).unwrap();
      setSuccessId(channel.id);
      setTimeout(() => setSuccessId(null), 2000);
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to update channel');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleSaveChannelConfig = async (channel: NotificationChannel) => {
    try {
      await updateChannel({ id: channel.id, config: channelConfigForms[channel.id] || {} }).unwrap();
      setSuccessId(channel.id);
      setExpandedChannelId(null);
      setTimeout(() => setSuccessId(null), 2000);
      refetchChannels();
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to save config');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleDeleteChannel = async (channelId: string) => {
    try {
      await deleteChannel(channelId).unwrap();
      refetchChannels();
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to remove channel');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleTestChannel = async (channelId: string) => {
    try {
      await testChannel(channelId).unwrap();
      setTestSuccessId(channelId);
      setTimeout(() => setTestSuccessId(null), 3000);
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Test notification failed');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleConnectProvider = async (provider: NotificationProvider) => {
    try {
      await createChannel({ provider_id: provider.id, config: newChannelConfig }).unwrap();
      setConnectProviderId(null);
      setNewChannelConfig({});
      refetchChannels();
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to connect provider');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const togglePasswordVisibility = (fieldKey: string) => {
    setShowPasswords((prev) => ({ ...prev, [fieldKey]: !prev[fieldKey] }));
  };

  const renderConfigField = (field: ConfigField, value: unknown, onChange: (key: string, value: unknown) => void, prefix: string) => {
    const passwordKey = `${prefix}-${field.key}`;
    return (
      <div key={field.key}>
        <div className="flex items-center justify-between mb-2">
          <label className="block text-[10px] text-green-800 uppercase font-black">
            {field.label} {field.required && <span className="text-red-500">*</span>}
          </label>
          {field.help_url && (
            <a
              href={field.help_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[10px] text-green-700 hover:text-green-400 transition-colors uppercase"
            >
              → How to get this
            </a>
          )}
        </div>
        {field.type === 'password' ? (
          <div className="relative">
            <input
              type={showPasswords[passwordKey] ? 'text' : 'password'}
              placeholder={field.placeholder}
              value={String(value ?? '')}
              onChange={(e) => onChange(field.key, e.target.value)}
              className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500 pr-10"
            />
            <button
              type="button"
              onClick={() => togglePasswordVisibility(passwordKey)}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-green-800 hover:text-green-500 transition-colors"
            >
              {showPasswords[passwordKey] ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        ) : field.type === 'select' ? (
          <select
            value={String(value ?? '')}
            onChange={(e) => onChange(field.key, e.target.value)}
            className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500"
          >
            <option value="">— select —</option>
            {(field.options ?? []).map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
        ) : (
          <input
            type={field.type}
            placeholder={field.placeholder}
            value={String(value ?? '')}
            onChange={(e) => onChange(field.key, field.type === 'number' ? Number(e.target.value) : e.target.value)}
            className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500"
          />
        )}
        {field.description && (
          <p className="text-[10px] text-green-900 mt-1 leading-relaxed">{field.description}</p>
        )}
      </div>
    );
  };

  const getTypeBadgeClasses = (type: string) => {
    switch (type.toLowerCase()) {
      case 'smtp':
      case 'email':
        return 'bg-blue-900/30 text-blue-400 border border-blue-900';
      case 'slack':
        return 'bg-purple-900/30 text-purple-400 border border-purple-900';
      case 'telegram':
        return 'bg-cyan-900/30 text-cyan-400 border border-cyan-900';
      case 'webhook':
        return 'bg-orange-900/30 text-orange-400 border border-orange-900';
      default:
        return 'bg-green-900/30 text-green-400 border border-green-900';
    }
  };

  const SECRET_KEYS = new Set([
    'webhook_url',
    'url',
    'secret_value',
    'channel_access_token',
    'bot_token',
  ]);

  const getConfigSummary = (config: Record<string, unknown>) => {
    const entries = Object.entries(config).filter(
      ([, v]) => v !== '' && v !== null && v !== undefined
    );
    if (entries.length === 0) return 'No configuration';
    return entries
      .map(([k, v]) => {
        const raw = String(v);
        let display: string;
        if (SECRET_KEYS.has(k)) {
          display = raw.startsWith('http') ? maskWebhookURL(raw) : '***';
        } else if (raw.length > 30) {
          display = `${raw.slice(0, 27)}...`;
        } else {
          display = raw;
        }
        return `${k}: ${display}`;
      })
      .join(', ');
  };

  if (!mounted || userLoading) return (
    <div className="min-h-screen bg-black flex items-center justify-center font-mono">
      <div className="flex flex-col items-center gap-4 animate-pulse">
        <Loader2 className="w-8 h-8 animate-spin text-green-500" />
        <span className="text-[10px] text-green-800 font-black uppercase tracking-widest">Verifying_Session...</span>
      </div>
    </div>
  );

  return (
    <div className="p-8 max-w-7xl mx-auto font-mono text-green-500">
      {errorMsg && (
        <div className="mb-6 p-3 bg-red-900/20 border border-red-900 text-red-500 text-[10px] font-black uppercase flex items-center gap-2">
          <AlertCircle className="w-4 h-4" /> {errorMsg}
        </div>
      )}

      <div className="mb-16 border-b border-green-900 pb-10">
        <h1 className="text-4xl font-black text-green-400 tracking-tighter uppercase italic flex items-center gap-3">
          <Bell className="w-9 h-9" /> Notification Channels
        </h1>
        <p className="text-[10px] text-green-800 tracking-[0.5em] mt-2 uppercase">Channel Configuration & Testing</p>
      </div>

      {/* My Channels Section */}
      <section className="mb-16">
        <h2 className="text-sm font-black mb-6 flex items-center gap-3 text-green-400 uppercase">
          <Settings className="w-4 h-4" /> My_Channels
          <span className="text-[9px] text-green-900 font-black ml-2">({channels?.length || 0})</span>
        </h2>

        {channelsLoading ? (
          <div className="py-12 text-center animate-pulse text-green-900 uppercase italic tracking-widest">
            <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2" />
            Loading Channels...
          </div>
        ) : !channels || channels.length === 0 ? (
          <div className="border border-dashed border-green-900 p-12 text-center">
            <Bell className="w-10 h-10 mx-auto mb-3 text-green-900" />
            <p className="text-xs text-green-900 uppercase font-black">No channels configured yet</p>
            <p className="text-[10px] text-green-950 mt-1">Connect a provider below to start receiving notifications.</p>
          </div>
        ) : (
          <div className="space-y-3">
            {channels.map((channel) => {
              const provider = channel.provider;
              return (
                <div key={channel.id} className="bg-black border border-green-900 rounded-sm shadow-xl relative overflow-hidden">
                  {/* Channel header */}
                  <div className="p-5 flex items-center justify-between">
                    <div className="flex items-center gap-4">
                      <div className={`w-9 h-9 rounded-sm flex items-center justify-center ${channel.enabled ? 'bg-green-500 text-black shadow-[0_0_10px_rgba(34,197,94,0.3)]' : 'bg-green-900/20 text-green-900 border border-green-900'}`}>
                        {successId === channel.id ? <CheckCircle2 className="w-4 h-4" /> : <Bell className="w-4 h-4" />}
                      </div>
                      <div>
                        <div className="flex items-center gap-3">
                          <span className="font-bold text-green-100 uppercase tracking-tighter">{provider?.name || 'Unknown Provider'}</span>
                          {provider && (
                            <span className={`inline-block px-3 py-0.5 text-[9px] font-black rounded-sm uppercase ${getTypeBadgeClasses(provider.type)}`}>
                              {provider.type}
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-green-900 mt-0.5 max-w-md truncate">
                          {channel.provider?.type === 'email' && user
                            ? `→ ${user.email}`
                            : getConfigSummary(channel.config)}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      {/* Test button */}
                      <button
                        onClick={() => handleTestChannel(channel.id)}
                        disabled={testing || !channel.enabled}
                        className={`flex items-center gap-1.5 text-[10px] font-black uppercase transition-all px-3 py-1.5 border rounded-sm disabled:opacity-30 disabled:cursor-not-allowed ${
                          testSuccessId === channel.id
                            ? 'border-green-500 text-green-400 bg-green-500/10'
                            : 'border-green-900 text-green-800 hover:text-green-500 hover:border-green-500'
                        }`}
                      >
                        {testSuccessId === channel.id ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Send className="w-3.5 h-3.5" />}
                        {testSuccessId === channel.id ? 'Sent' : 'Test'}
                      </button>

                      {/* Toggle */}
                      <button
                        onClick={() => handleToggleChannel(channel)}
                        className={`flex items-center gap-1.5 text-[10px] font-black uppercase transition-all ${channel.enabled ? 'text-green-400' : 'text-green-900'}`}
                      >
                        {channel.enabled ? <ToggleRight className="w-7 h-7" /> : <ToggleLeft className="w-7 h-7" />}
                      </button>

                      {/* Config */}
                      <button
                        onClick={() => setExpandedChannelId(expandedChannelId === channel.id ? null : channel.id)}
                        className="text-green-800 hover:text-green-500 transition-colors border border-green-900 rounded-sm p-1.5"
                      >
                        <Settings className="w-3.5 h-3.5" />
                      </button>

                      {/* Remove */}
                      <button
                        onClick={() => handleDeleteChannel(channel.id)}
                        className="text-red-900 hover:text-red-500 transition-colors border border-red-900 rounded-sm p-1.5"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  {/* Expandable config edit */}
                  {expandedChannelId === channel.id && provider?.user_config_fields && (
                    <div className="border-t border-green-900 p-6 bg-green-950/5">
                      <h3 className="text-[10px] text-green-800 font-black uppercase tracking-widest mb-4">Channel Configuration</h3>
                      <div className="space-y-4">
                        {provider.user_config_fields.map((field) =>
                          renderConfigField(
                            field,
                            channelConfigForms[channel.id]?.[field.key],
                            (key, value) => setChannelConfigForms((prev) => ({
                              ...prev,
                              [channel.id]: { ...prev[channel.id], [key]: value },
                            })),
                            `channel-${channel.id}`
                          )
                        )}
                        <div className="pt-4 border-t border-green-900/50 flex gap-3">
                          <button
                            onClick={() => handleSaveChannelConfig(channel)}
                            disabled={updatingChannel}
                            className="bg-green-500 hover:bg-green-400 text-black font-black py-2 px-6 rounded-sm transition-all disabled:opacity-50 disabled:cursor-not-allowed uppercase text-xs flex items-center gap-2"
                          >
                            {updatingChannel ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                            {updatingChannel ? 'Saving...' : 'Save'}
                          </button>
                          <button
                            onClick={() => setExpandedChannelId(null)}
                            className="border border-green-900 text-green-800 hover:text-green-500 font-black py-2 px-6 rounded-sm transition-all uppercase text-xs flex items-center gap-2"
                          >
                            <X className="w-4 h-4" /> Cancel
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Available Providers Section */}
      <section>
        <h2 className="text-sm font-black mb-6 flex items-center gap-3 text-green-400 uppercase">
          <Plus className="w-4 h-4" /> Available_Providers
          <span className="text-[9px] text-green-900 font-black ml-2">({availableProviders.length})</span>
        </h2>

        {providersLoading ? (
          <div className="py-12 text-center animate-pulse text-green-900 uppercase italic tracking-widest">
            <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2" />
            Loading Providers...
          </div>
        ) : availableProviders.length === 0 ? (
          <div className="border border-dashed border-green-900 p-12 text-center">
            <CheckCircle2 className="w-10 h-10 mx-auto mb-3 text-green-900" />
            <p className="text-xs text-green-900 uppercase font-black">All providers connected</p>
            <p className="text-[10px] text-green-950 mt-1">You have connected all available notification providers.</p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {availableProviders.map((provider) => (
              <div key={provider.id} className="bg-black border border-green-900 rounded-sm shadow-xl overflow-hidden">
                <div className="p-5">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-3">
                      <div className="w-9 h-9 rounded-sm flex items-center justify-center bg-green-900/20 text-green-500 border border-green-900">
                        <Bell className="w-4 h-4" />
                      </div>
                      <div>
                        <span className="font-bold text-green-100 uppercase tracking-tighter">{provider.name}</span>
                        <span className={`inline-block ml-2 px-2 py-0.5 text-[9px] font-black rounded-sm uppercase ${getTypeBadgeClasses(provider.type)}`}>
                          {provider.type}
                        </span>
                      </div>
                    </div>
                    {connectProviderId !== provider.id && (
                      <button
                        onClick={() => {
                          setConnectProviderId(provider.id);
                          setNewChannelConfig({});
                        }}
                        className="bg-green-500 hover:bg-green-400 text-black font-black py-1.5 px-4 rounded-sm transition-all uppercase text-[10px] flex items-center gap-1.5"
                      >
                        <Plus className="w-3.5 h-3.5" /> Connect
                      </button>
                    )}
                  </div>

                  {provider.user_config_fields && provider.user_config_fields.length > 0 && connectProviderId !== provider.id && (
                    <p className="text-[10px] text-green-900 mt-2">
                      Requires: {provider.user_config_fields.map(f => f.label).join(', ')}
                    </p>
                  )}
                </div>

                {/* Connect form */}
                {connectProviderId === provider.id && (
                  <div className="border-t border-green-900 p-5 bg-green-950/5">
                    <h3 className="text-[10px] text-green-800 font-black uppercase tracking-widest mb-4">Configure Connection</h3>
                    {(provider.user_config_fields ?? []).length === 0 ? (
                      provider.type === 'email' && user ? (
                        <div className="border border-green-900/50 bg-green-950/10 p-3 mb-4 text-[11px] text-green-600 leading-relaxed">
                          <span className="font-black uppercase text-green-400">📧 Notifications go to your account email:</span>
                          <br />
                          <span className="text-green-300 font-mono">{user.email}</span>
                          <br />
                          <span className="text-green-700">Update your email in Profile to change this.</span>
                        </div>
                      ) : (
                        <p className="text-xs text-green-900 italic mb-4">No additional configuration needed.</p>
                      )
                    ) : (
                      <div className="space-y-4">
                        {provider.user_config_fields!.map((field) =>
                          renderConfigField(
                            field,
                            newChannelConfig[field.key],
                            (key, value) => setNewChannelConfig((prev) => ({ ...prev, [key]: value })),
                            `new-${provider.id}`
                          )
                        )}
                      </div>
                    )}
                    <div className="pt-4 mt-4 border-t border-green-900/50 flex gap-3">
                      <button
                        onClick={() => handleConnectProvider(provider)}
                        disabled={creating}
                        className="bg-green-500 hover:bg-green-400 text-black font-black py-2 px-6 rounded-sm transition-all disabled:opacity-50 disabled:cursor-not-allowed uppercase text-xs flex items-center gap-2"
                      >
                        {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                        {creating ? 'Connecting...' : 'Save & Connect'}
                      </button>
                      <button
                        onClick={() => {
                          setConnectProviderId(null);
                          setNewChannelConfig({});
                        }}
                        className="border border-green-900 text-green-800 hover:text-green-500 font-black py-2 px-6 rounded-sm transition-all uppercase text-xs flex items-center gap-2"
                      >
                        <X className="w-4 h-4" /> Cancel
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
