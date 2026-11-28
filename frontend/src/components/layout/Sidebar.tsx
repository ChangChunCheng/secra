'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Bell,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  FileText,
  LayoutDashboard,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
  type LucideIcon,
} from 'lucide-react';
import { useI18n, type TranslationKey } from '@/i18n';
import { OrgRole } from '@/lib/gen/v2/common';
import { setSidebarOpen, toggleSidebarCollapsed } from '@/lib/slices/ui';
import { useAppDispatch, useAppSelector } from '@/lib/store';

interface NavItem {
  href: string;
  labelKey: TranslationKey;
  icon: LucideIcon;
  badgeKey?: TranslationKey;
  exact?: boolean;
}

interface NavSection {
  titleKey: TranslationKey;
  items: NavItem[];
}

export function Sidebar() {
  const { t } = useI18n();
  const pathname = usePathname();
  const dispatch = useAppDispatch();

  const user = useAppSelector((state) => state.auth.user);
  const activeTeamSlug = useAppSelector((state) => state.team.activeTeamSlug) ?? 'default';
  const { sidebarOpen, sidebarCollapsed } = useAppSelector((state) => state.ui);

  const isAdmin = user?.orgRole === OrgRole.ORG_ROLE_ADMIN;
  const isAnalystOrAdmin =
    isAdmin || user?.orgRole === OrgRole.ORG_ROLE_ANALYST;

  const teamBase = `/teams/${encodeURIComponent(activeTeamSlug)}`;

  const sections: NavSection[] = [
    {
      titleKey: 'nav.sectionIntelligence',
      items: [
        {
          href: '/',
          labelKey: 'nav.dashboard',
          icon: LayoutDashboard,
          exact: true,
        },
        {
          href: '/vulnerabilities',
          labelKey: 'nav.vulnerabilities',
          icon: ShieldAlert,
        },
        {
          href: '/advisories',
          labelKey: 'nav.advisories',
          icon: FileText,
          exact: true,
        },
      ],
    },
    {
      titleKey: 'nav.sectionIngestion',
      items: [
        {
          href: '/advisories/submit',
          labelKey: 'nav.submitAdvisory',
          icon: Upload,
        },
        {
          href: '/advisories/review',
          labelKey: 'nav.reviewQueue',
          icon: ClipboardCheck,
          badgeKey: isAnalystOrAdmin ? 'nav.roleAnalyst' : undefined,
        },
      ],
    },
    {
      titleKey: 'nav.sectionTeamOps',
      items: [
        {
          href: `${teamBase}/assets`,
          labelKey: 'nav.teamAssets',
          icon: Server,
        },
        {
          href: `${teamBase}/alerts`,
          labelKey: 'nav.teamAlerts',
          icon: Bell,
        },
      ],
    },
    {
      titleKey: 'nav.sectionAdministration',
      items: [
        {
          href: '/admin',
          labelKey: 'nav.admin',
          icon: Settings,
          badgeKey: isAdmin ? 'nav.roleAdmin' : undefined,
        },
      ],
    },
  ];

  const isActive = (item: NavItem) => {
    if (!pathname) {
      return false;
    }
    if (item.exact) {
      return pathname === item.href;
    }
    return pathname === item.href || pathname.startsWith(`${item.href}/`);
  };

  const renderNavContent = (collapsed: boolean) => (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center justify-between border-b border-slate-800 px-3">
        <Link
          href="/"
          className="flex items-center gap-2.5 overflow-hidden text-slate-100"
          onClick={() => dispatch(setSidebarOpen(false))}
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-cyan-500/40 bg-cyan-500/15 text-cyan-400">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-sm font-bold tracking-wider text-slate-100">
                  {t('app.name')}
                </span>
                <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  {t('app.version')}
                </span>
              </div>
              <p className="truncate text-[10px] text-slate-400">{t('app.subtitle')}</p>
            </div>
          )}
        </Link>

        <button
          type="button"
          onClick={() => dispatch(setSidebarOpen(false))}
          aria-label={t('nav.closeMenu')}
          className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4" aria-label="Primary">
        {sections.map((section) => (
          <div key={section.titleKey}>
            {!collapsed && (
              <div className="mb-1.5 px-2.5 text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
                {t(section.titleKey)}
              </div>
            )}
            <ul className="space-y-1">
              {section.items.map((item) => {
                const Icon = item.icon;
                const active = isActive(item);
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={() => dispatch(setSidebarOpen(false))}
                      title={collapsed ? t(item.labelKey) : undefined}
                      className={`group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors ${
                        active
                          ? 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                          : 'border border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active
                            ? 'text-cyan-400'
                            : 'text-slate-400 group-hover:text-slate-200'
                        }`}
                        aria-hidden="true"
                      />
                      {!collapsed && (
                        <>
                          <span className="flex-1 truncate">{t(item.labelKey)}</span>
                          {item.badgeKey && (
                            <span className="rounded border border-slate-700 bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                              {t(item.badgeKey)}
                            </span>
                          )}
                        </>
                      )}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="hidden border-t border-slate-800 p-2 lg:block">
        <button
          type="button"
          onClick={() => dispatch(toggleSidebarCollapsed())}
          aria-label={
            collapsed ? t('nav.expandSidebar') : t('nav.collapseSidebar')
          }
          className="flex w-full items-center justify-center gap-2 rounded-md px-2 py-1.5 text-xs text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
        >
          {collapsed ? (
            <ChevronRight className="h-4 w-4" />
          ) : (
            <>
              <ChevronLeft className="h-4 w-4" />
              <span>{t('nav.collapseSidebar')}</span>
            </>
          )}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop rail */}
      <aside
        className={`hidden shrink-0 border-r border-slate-800 bg-slate-900/95 transition-[width] duration-200 lg:block ${
          sidebarCollapsed ? 'w-16' : 'w-64'
        }`}
      >
        {renderNavContent(sidebarCollapsed)}
      </aside>

      {/* Mobile drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => dispatch(setSidebarOpen(false))}
            aria-hidden="true"
          />
          <aside className="relative z-10 flex w-64 max-w-[85vw] flex-col border-r border-slate-800 bg-slate-900 shadow-2xl">
            {renderNavContent(false)}
          </aside>
        </div>
      )}
    </>
  );
}

export default Sidebar;
