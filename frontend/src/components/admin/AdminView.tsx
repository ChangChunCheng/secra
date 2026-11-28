'use client';

import { useState } from 'react';
import {
  Activity,
  Info,
  KeyRound,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { useI18n } from '@/i18n';
import { OrgRole } from '@/lib/gen/v2/common';
import { useAppSelector } from '@/lib/store';
import { AuditLogsPanel } from './AuditLogsPanel';
import { CollectorsPanel } from './CollectorsPanel';
import { TokensMcpPanel } from './TokensMcpPanel';
import { UsersTeamsPanel } from './UsersTeamsPanel';

export type AdminTab = 'collectors' | 'usersTeams' | 'tokensMcp' | 'auditLogs';

export interface AdminViewProps {
  initialTab?: AdminTab;
}

export function AdminView({ initialTab = 'collectors' }: AdminViewProps) {
  const { t } = useI18n();
  const user = useAppSelector((state) => state.auth.user);
  const timezone = useAppSelector((state) => state.ui.timezone);

  const [activeTab, setActiveTab] = useState<AdminTab>(initialTab);
  const showNonAdminNotice =
    Boolean(user) && user?.orgRole !== OrgRole.ORG_ROLE_ADMIN;

  return (
    <div className="space-y-6">
      {/* Header */}
      <header>
        <h1 className="text-xl font-bold tracking-tight text-slate-100">
          {t('views.admin.title')}
        </h1>
        <p className="mt-1 text-xs text-slate-400">
          {t('views.admin.subtitle')}
        </p>
      </header>

      {showNonAdminNotice && (
        <div
          role="note"
          className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-100"
        >
          <Info
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
            aria-hidden="true"
          />
          <div>
            <p className="font-semibold">
              {t('views.admin.adminRequiredNoticeTitle')}
            </p>
            <p className="mt-0.5 text-amber-200/85">
              {t('views.admin.adminRequiredNoticeDesc')}
            </p>
          </div>
        </div>
      )}

      {/* 4-Tab Navigation */}
      <div
        role="tablist"
        aria-label={t('views.admin.title')}
        className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'collectors'}
          onClick={() => setActiveTab('collectors')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'collectors'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <Activity className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.admin.collectorsTab')}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'usersTeams'}
          onClick={() => setActiveTab('usersTeams')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'usersTeams'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <Users className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.admin.usersTeamsTab')}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'tokensMcp'}
          onClick={() => setActiveTab('tokensMcp')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'tokensMcp'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.admin.tokensMcpTab')}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'auditLogs'}
          onClick={() => setActiveTab('auditLogs')}
          className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-semibold transition-colors ${
            activeTab === 'auditLogs'
              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
              : 'border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('views.admin.auditLogsTab')}</span>
        </button>
      </div>

      {/* Tab Content */}
      {activeTab === 'collectors' && <CollectorsPanel timezone={timezone} />}
      {activeTab === 'usersTeams' && <UsersTeamsPanel />}
      {activeTab === 'tokensMcp' && <TokensMcpPanel timezone={timezone} />}
      {activeTab === 'auditLogs' && <AuditLogsPanel timezone={timezone} />}
    </div>
  );
}

export default AdminView;
