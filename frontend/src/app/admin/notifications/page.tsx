'use client';
import { useEffect, useState } from 'react';
import { useGetAdminProvidersQuery, useUpdateProviderMutation, useSeedProvidersMutation, useTestProviderConfigMutation } from '@/lib/features/apiSlice';
import { Bell, Loader2, AlertCircle, CheckCircle2, Settings, Save, Eye, EyeOff, ToggleLeft, ToggleRight, Plus, ShieldCheck, Send } from 'lucide-react';
import { useSelector } from 'react-redux';
import { RootState } from '@/lib/store';
import { useRouter } from 'next/navigation';
import type { NotificationProvider, ConfigField } from '@/lib/types';

function providerStatus(p: NotificationProvider): 'configured' | 'incomplete' | 'hidden' {
  if (!p.enabled) return 'hidden';
  const fields = p.provider_config_fields ?? [];
  const cfg = (p.config ?? {}) as Record<string, unknown>;
  const incomplete = fields.some(
    (f) => f.required && (cfg[f.key] === undefined || cfg[f.key] === '' || cfg[f.key] === null)
  );
  return incomplete ? 'incomplete' : 'configured';
}

export default function AdminNotificationsPage() {
  const [mounted, setMounted] = useState(false);
  const { user: currentUser, isAuthenticated } = useSelector((state: RootState) => state.auth);
  const router = useRouter();

  const { data: providers, isLoading, isError, refetch } = useGetAdminProvidersQuery();
  const [updateProvider, { isLoading: updating }] = useUpdateProviderMutation();
  const [seedProviders, { isLoading: seeding }] = useSeedProvidersMutation();

  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [configForms, setConfigForms] = useState<Record<string, Record<string, unknown>>>({});
  const [showPasswords, setShowPasswords] = useState<Record<string, boolean>>({});
  const [successId, setSuccessId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [testingProvider, setTestingProvider] = useState<NotificationProvider | null>(null);
  const [testUserConfig, setTestUserConfig] = useState<Record<string, unknown>>({});
  const [testResult, setTestResult] = useState<
    { kind: 'success' } | { kind: 'error'; message: string } | null
  >(null);
  const [testProviderConfig, { isLoading: testing }] = useTestProviderConfigMutation();

  const openTestModal = (provider: NotificationProvider) => {
    const saved = typeof window !== 'undefined'
      ? localStorage.getItem(`secra:test:provider:${provider.type}`)
      : null;
    setTestUserConfig(saved ? JSON.parse(saved) : {});
    setTestResult(null);
    setTestingProvider(provider);
  };

  useEffect(() => {
    setMounted(true);
    if (mounted && !isAuthenticated) {
      router.push('/login');
    } else if (mounted && currentUser && currentUser.role !== 'admin') {
      router.push('/');
    }
  }, [currentUser, isAuthenticated, mounted, router]);

  // Initialize config forms when providers load
  useEffect(() => {
    if (providers) {
      const forms: Record<string, Record<string, unknown>> = {};
      providers.forEach((p) => {
        forms[p.id] = { ...p.config };
      });
      setConfigForms(forms);
    }
  }, [providers]);

  const handleToggleEnabled = async (provider: NotificationProvider) => {
    // Going from disabled -> enabled: block if required fields missing.
    if (!provider.enabled && providerStatus({ ...provider, enabled: true }) === 'incomplete') {
      setErrorMsg('Configure required fields first');
      setTimeout(() => setErrorMsg(null), 3000);
      return;
    }
    try {
      await updateProvider({ id: provider.id, enabled: !provider.enabled }).unwrap();
      setSuccessId(provider.id);
      setTimeout(() => setSuccessId(null), 2000);
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to update provider');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleSaveConfig = async (provider: NotificationProvider) => {
    try {
      await updateProvider({ id: provider.id, config: configForms[provider.id] || {} }).unwrap();
      setSuccessId(provider.id);
      setTimeout(() => setSuccessId(null), 2000);
      refetch();
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to save config');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const handleSeedProviders = async () => {
    try {
      await seedProviders().unwrap();
      refetch();
    } catch (err: any) {
      setErrorMsg(err.data?.error || 'Failed to seed providers');
      setTimeout(() => setErrorMsg(null), 3000);
    }
  };

  const updateConfigField = (providerId: string, key: string, value: unknown) => {
    setConfigForms((prev) => ({
      ...prev,
      [providerId]: { ...prev[providerId], [key]: value },
    }));
  };

  const togglePasswordVisibility = (fieldKey: string) => {
    setShowPasswords((prev) => ({ ...prev, [fieldKey]: !prev[fieldKey] }));
  };

  const renderConfigField = (providerId: string, field: ConfigField) => {
    const value = configForms[providerId]?.[field.key] ?? '';
    const passwordKey = `${providerId}-${field.key}`;

    return (
      <div key={field.key}>
        <label className="block text-[10px] text-green-800 uppercase font-black mb-2">
          {field.label} {field.required && <span className="text-red-500">*</span>}
          {field.help_url && (
            <a
              href={field.help_url}
              target="_blank"
              rel="noreferrer"
              className="ml-2 text-[10px] underline text-green-600"
            >
              → How to get this
            </a>
          )}
        </label>
        {field.type === 'password' ? (
          <div className="relative">
            <input
              type={showPasswords[passwordKey] ? 'text' : 'password'}
              placeholder={field.placeholder}
              value={String(value)}
              onChange={(e) => updateConfigField(providerId, field.key, e.target.value)}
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
            value={String(value)}
            onChange={(e) => updateConfigField(providerId, field.key, e.target.value)}
            className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500"
          >
            <option value="">— select —</option>
            {(field.options ?? []).map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        ) : (
          <input
            type={field.type}
            placeholder={field.placeholder}
            value={String(value)}
            onChange={(e) => updateConfigField(providerId, field.key, field.type === 'number' ? Number(e.target.value) : e.target.value)}
            className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500"
          />
        )}
        {field.description && (
          <p className="mt-1 text-[10px] text-green-700/70">{field.description}</p>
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

  if (!mounted || !isAuthenticated || currentUser?.role !== 'admin') return <div className="bg-black min-h-screen" />;

  const providerConfigured = (providers ?? []).filter(
    (p) => p.provider_config_fields && p.provider_config_fields.length > 0
  );
  const channelTypeOnly = (providers ?? []).filter(
    (p) => !p.provider_config_fields || p.provider_config_fields.length === 0
  );

  if (isError) return (
    <div className="p-20 text-center text-red-500 border border-dashed border-red-900 mx-auto max-w-7xl mt-10 font-mono shadow-2xl">
      <AlertCircle className="mx-auto mb-4 w-10 h-10" />
      <h2 className="text-2xl font-black mb-2 uppercase italic">Clearance Required</h2>
      <p className="text-xs uppercase opacity-70">Administrator access is required for this area.</p>
    </div>
  );

  return (
    <div className="p-8 max-w-7xl mx-auto font-mono text-green-500">
      {errorMsg && (
        <div className="mb-6 p-3 bg-red-900/20 border border-red-900 text-red-500 text-[10px] font-black uppercase flex items-center gap-2">
          <AlertCircle className="w-4 h-4" /> {errorMsg}
        </div>
      )}

      <div className="mb-12 border-l-4 border-yellow-500 pl-6 py-2 bg-yellow-500/5 flex justify-between items-end">
        <div>
          <h1 className="text-3xl font-black text-yellow-500 uppercase italic tracking-tighter flex items-center gap-3">
            <Bell className="w-8 h-8" /> Notification Providers
          </h1>
          <p className="text-[10px] text-yellow-800 uppercase tracking-widest mt-1">Provider Configuration & Management</p>
        </div>
        <div className="text-right">
          <div className="text-[9px] text-yellow-900 font-black mb-1 uppercase tracking-widest">Active Providers</div>
          <div className="text-2xl font-bold text-yellow-500 tabular-nums">{providers?.filter(p => p.enabled).length || 0} / {providers?.length || 0}</div>
        </div>
      </div>

      {/* Seed button when no providers exist */}
      {!isLoading && (!providers || providers.length === 0) && (
        <div className="border border-dashed border-green-900 p-12 text-center mb-8">
          <Bell className="w-12 h-12 mx-auto mb-4 text-green-900" />
          <h2 className="text-lg font-black text-green-800 uppercase mb-2">No Providers Configured</h2>
          <p className="text-xs text-green-900 mb-6">Initialize the default notification providers to get started.</p>
          <button
            onClick={handleSeedProviders}
            disabled={seeding}
            className="bg-green-500 hover:bg-green-400 text-black font-black py-3 px-8 rounded-sm transition-all disabled:opacity-50 disabled:cursor-not-allowed uppercase text-sm flex items-center gap-2 mx-auto"
          >
            {seeding ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
            {seeding ? 'Initializing...' : 'Initialize Providers'}
          </button>
        </div>
      )}

      {isLoading ? (
        <div className="py-20 text-center animate-pulse text-green-900 uppercase italic tracking-widest">
          <Loader2 className="w-8 h-8 animate-spin mx-auto mb-4" />
          Loading Providers...
        </div>
      ) : (
        <>
          {/* Provider Configurations zone */}
          <section className="mb-12">
            <div className="mb-4 text-[10px] text-green-700 uppercase tracking-widest font-black">
              PROVIDER CONFIGURATIONS &mdash; Configure shared infrastructure that all users will connect to.
            </div>
            <div className="space-y-4">
              {providerConfigured.map((provider) => {
                const status = providerStatus(provider);
                return (
                <div key={provider.id} className="bg-black border border-green-900 rounded-sm shadow-2xl relative overflow-hidden">
                  {updating && successId === provider.id && (
                    <div className="absolute inset-0 bg-black/40 backdrop-blur-[1px] z-10 flex items-center justify-center">
                      <Loader2 className="w-8 h-8 animate-spin text-yellow-500" />
                    </div>
                  )}

                  {/* Provider header */}
                  <div className="p-5 flex items-center justify-between">
                    <div className="flex items-center gap-4">
                      <div className={`w-10 h-10 rounded-sm flex items-center justify-center ${provider.enabled ? 'bg-green-500 text-black shadow-[0_0_15px_rgba(34,197,94,0.4)]' : 'bg-green-900/20 text-green-900 border border-green-900'}`}>
                        {successId === provider.id ? <CheckCircle2 className="w-5 h-5" /> : <Bell className="w-5 h-5" />}
                      </div>
                      <div>
                        <div className="flex items-center gap-3">
                          <span className="font-bold text-green-100 uppercase tracking-tighter text-lg">{provider.name}</span>
                          <span className={`inline-block px-3 py-0.5 text-[9px] font-black rounded-sm uppercase ${getTypeBadgeClasses(provider.type)}`}>
                            {provider.type}
                          </span>
                          {status === 'configured' && (
                            <span className="inline-block px-2 py-0.5 text-[9px] font-black rounded-sm uppercase bg-green-900/30 text-green-400 border border-green-900">
                              🟢 Configured
                            </span>
                          )}
                          {status === 'incomplete' && (
                            <span className="inline-block px-2 py-0.5 text-[9px] font-black rounded-sm uppercase bg-yellow-900/30 text-yellow-400 border border-yellow-900">
                              🟡 Incomplete
                            </span>
                          )}
                          {status === 'hidden' && (
                            <span className="inline-block px-2 py-0.5 text-[9px] font-black rounded-sm uppercase bg-gray-900/30 text-gray-400 border border-gray-700">
                              ⚪ Hidden
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-green-900 mt-0.5">
                          Updated {new Date(provider.updated_at).toISOString().split('T')[0]}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4">
                      {/* Toggle */}
                      <button
                        onClick={() => handleToggleEnabled(provider)}
                        className={`flex items-center gap-2 text-[10px] font-black uppercase transition-all ${provider.enabled ? 'text-green-400' : 'text-green-900'}`}
                      >
                        {provider.enabled ? (
                          <><ToggleRight className="w-8 h-8" /> Enabled</>
                        ) : (
                          <><ToggleLeft className="w-8 h-8" /> Disabled</>
                        )}
                      </button>

                      {/* Test config */}
                      <button
                        onClick={() => openTestModal(provider)}
                        disabled={status !== 'configured'}
                        title={status !== 'configured' ? 'Save valid config first' : 'Send a test message'}
                        className="text-green-800 hover:text-green-500 transition-colors border border-green-900 rounded-sm p-2 disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:text-green-800"
                      >
                        <Send className="w-4 h-4" />
                      </button>

                      {/* Expand config */}
                      <button
                        onClick={() => setExpandedId(expandedId === provider.id ? null : provider.id)}
                        className="text-green-800 hover:text-green-500 transition-colors border border-green-900 rounded-sm p-2"
                      >
                        <Settings className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {/* Expandable config section */}
                  {expandedId === provider.id && (
                    <div className="border-t border-green-900 p-6 bg-green-950/5">
                      <h3 className="text-[10px] text-green-800 font-black uppercase tracking-widest mb-4 flex items-center gap-2">
                        <ShieldCheck className="w-3 h-3" /> Provider Configuration
                      </h3>
                      {provider.provider_config_fields && provider.provider_config_fields.length > 0 ? (
                        <div className="space-y-4">
                          {provider.provider_config_fields.map((field) => renderConfigField(provider.id, field))}
                          <div className="pt-4 border-t border-green-900/50">
                            <button
                              onClick={() => handleSaveConfig(provider)}
                              disabled={updating}
                              className="bg-green-500 hover:bg-green-400 text-black font-black py-2 px-6 rounded-sm transition-all disabled:opacity-50 disabled:cursor-not-allowed uppercase text-xs flex items-center gap-2"
                            >
                              {updating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                              {updating ? 'Saving...' : 'Save Configuration'}
                            </button>
                          </div>
                        </div>
                      ) : (
                        <p className="text-xs text-green-900 italic">No configuration fields defined for this provider.</p>
                      )}
                    </div>
                  )}
                </div>
                );
              })}
            </div>
          </section>

          {/* Channel Types zone */}
          <section>
            <div className="mb-4 text-[10px] text-green-700 uppercase tracking-widest font-black">
              CHANNEL TYPES &mdash; No admin-side configuration. Toggle controls whether this destination type is offered to users.
            </div>
            <div className="space-y-4">
              {channelTypeOnly.map((provider) => (
                <div key={provider.id} className="bg-black border border-green-900 rounded-sm shadow-2xl relative overflow-hidden">
                  {updating && successId === provider.id && (
                    <div className="absolute inset-0 bg-black/40 backdrop-blur-[1px] z-10 flex items-center justify-center">
                      <Loader2 className="w-8 h-8 animate-spin text-yellow-500" />
                    </div>
                  )}

                  <div className="p-5 flex items-center justify-between">
                    <div className="flex items-center gap-4">
                      <div className={`w-10 h-10 rounded-sm flex items-center justify-center ${provider.enabled ? 'bg-green-500 text-black shadow-[0_0_15px_rgba(34,197,94,0.4)]' : 'bg-green-900/20 text-green-900 border border-green-900'}`}>
                        {successId === provider.id ? <CheckCircle2 className="w-5 h-5" /> : <Bell className="w-5 h-5" />}
                      </div>
                      <div>
                        <div className="flex items-center gap-3">
                          <span className="font-bold text-green-100 uppercase tracking-tighter text-lg">{provider.name}</span>
                          <span className={`inline-block px-3 py-0.5 text-[9px] font-black rounded-sm uppercase ${getTypeBadgeClasses(provider.type)}`}>
                            {provider.type}
                          </span>
                        </div>
                        <div className="text-[10px] text-green-900 mt-0.5">
                          Updated {new Date(provider.updated_at).toISOString().split('T')[0]}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4">
                      <button
                        onClick={() => handleToggleEnabled(provider)}
                        className={`flex items-center gap-2 text-[10px] font-black uppercase transition-all ${provider.enabled ? 'text-green-400' : 'text-green-900'}`}
                      >
                        {provider.enabled ? (
                          <><ToggleRight className="w-8 h-8" /> Enabled</>
                        ) : (
                          <><ToggleLeft className="w-8 h-8" /> Disabled</>
                        )}
                      </button>
                    </div>
                  </div>

                  <div className="border-t border-green-900 px-5 py-4 bg-green-950/5">
                    <p className="text-xs text-green-700">
                      This provider type has no admin-side configuration. Users connect their own
                      destination on My Notifications. Required user fields:{' '}
                      <strong className="text-green-400">
                        {(provider.user_config_fields ?? []).map((f) => f.label).join(', ') || 'None'}
                      </strong>.
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </>
      )}

      {testingProvider && (
        <div
          className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-6"
          onClick={() => setTestingProvider(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-black border border-green-500 max-w-lg w-full p-6 font-mono"
          >
            <h3 className="text-sm font-black uppercase mb-4 text-green-400">
              Test {testingProvider.name}
            </h3>

            {testingProvider.type === 'email' && (testingProvider.user_config_fields ?? []).length === 0 ? (
              <p className="text-xs text-green-700 mb-4">
                The test message will be sent to your admin account email.
              </p>
            ) : (
              <div className="space-y-3 mb-4">
                {(testingProvider.user_config_fields ?? []).map((field) => (
                  <div key={field.key}>
                    <label className="block text-[10px] text-green-800 uppercase font-black mb-2">
                      {field.label} {field.required && <span className="text-red-500">*</span>}
                    </label>
                    <input
                      type={field.type === 'password' ? 'password' : 'text'}
                      placeholder={field.placeholder}
                      value={String(testUserConfig[field.key] ?? '')}
                      onChange={(e) =>
                        setTestUserConfig((prev) => ({ ...prev, [field.key]: e.target.value }))
                      }
                      className="w-full bg-black border border-green-900 rounded-sm px-4 py-2 text-sm text-green-100 outline-none focus:border-green-500"
                    />
                  </div>
                ))}
              </div>
            )}

            {testResult?.kind === 'error' && (
              <div className="text-xs text-red-400 mb-4 border border-red-900 px-3 py-2">
                {testResult.message}
              </div>
            )}
            {testResult?.kind === 'success' && (
              <div className="text-xs text-green-400 mb-4">✓ Test sent successfully</div>
            )}

            <div className="flex gap-3">
              <button
                onClick={async () => {
                  try {
                    await testProviderConfig({
                      providerId: testingProvider.id,
                      userConfig: testUserConfig,
                    }).unwrap();
                    localStorage.setItem(
                      `secra:test:provider:${testingProvider.type}`,
                      JSON.stringify(testUserConfig)
                    );
                    setTestResult({ kind: 'success' });
                  } catch (err: any) {
                    setTestResult({ kind: 'error', message: err.data?.error || 'Test failed' });
                  }
                }}
                disabled={testing}
                className="bg-green-500 hover:bg-green-400 text-black font-black py-2 px-6 rounded-sm transition-all disabled:opacity-50 uppercase text-xs"
              >
                {testing ? 'Sending…' : 'Send Test'}
              </button>
              <button
                onClick={() => setTestingProvider(null)}
                className="border border-green-900 text-green-800 hover:text-green-500 font-black py-2 px-6 rounded-sm transition-all uppercase text-xs"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
