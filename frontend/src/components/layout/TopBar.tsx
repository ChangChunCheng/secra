'use client';

import { Clock, LogOut, Menu, User as UserIcon } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useI18n } from '@/i18n';
import { OrgRole } from '@/lib/gen/v2/common';
import { logout } from '@/lib/slices/auth';
import { COMMON_TIMEZONES, setTimezone, toggleSidebar } from '@/lib/slices/ui';
import { useAppDispatch, useAppSelector } from '@/lib/store';
import { LocaleSwitcher } from './LocaleSwitcher';
import { QuickSearchBar } from './QuickSearchBar';
import { TeamSwitcher } from './TeamSwitcher';

function getOrgRoleLabelKey(role?: OrgRole) {
  switch (role) {
    case OrgRole.ORG_ROLE_ADMIN:
      return 'nav.roleAdmin' as const;
    case OrgRole.ORG_ROLE_ANALYST:
      return 'nav.roleAnalyst' as const;
    default:
      return 'nav.roleMember' as const;
  }
}

export function TopBar() {
  const { t } = useI18n();
  const dispatch = useAppDispatch();
  const router = useRouter();

  const user = useAppSelector((state) => state.auth.user);
  const { timezone, detectedTimezone } = useAppSelector((state) => state.ui);

  const timezoneOptions = Array.from(
    new Set<string>([detectedTimezone, ...COMMON_TIMEZONES, timezone].filter(Boolean)),
  );

  const handleLogout = () => {
    dispatch(logout());
    router.replace('/login');
  };

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-800 bg-slate-950/90 px-4 backdrop-blur-sm">
      <div className="flex min-w-0 flex-1 items-center gap-3">
        <button
          type="button"
          onClick={() => dispatch(toggleSidebar())}
          aria-label={t('nav.openMenu')}
          className="rounded-md border border-slate-800 bg-slate-900 p-1.5 text-slate-300 hover:border-slate-700 hover:text-slate-100 lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        <QuickSearchBar />
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <TeamSwitcher />

        <div className="hidden items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:border-slate-600 xl:inline-flex">
          <Clock className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
          <label className="sr-only" htmlFor="secra-timezone-select">
            {t('timezone.label')}
          </label>
          <select
            id="secra-timezone-select"
            aria-label={t('timezone.switcherAriaLabel')}
            value={timezone}
            onChange={(e) => dispatch(setTimezone(e.target.value))}
            className="max-w-[140px] cursor-pointer truncate bg-transparent pr-1 font-mono text-[11px] text-slate-200 outline-none focus:text-cyan-300"
          >
            {timezoneOptions.map((tz) => (
              <option key={tz} value={tz} className="bg-slate-900 text-slate-100">
                {tz === detectedTimezone && tz !== 'UTC'
                  ? t('timezone.localOption', { zone: tz })
                  : tz}
              </option>
            ))}
          </select>
        </div>

        <LocaleSwitcher />

        {user && (
          <div className="flex items-center gap-2 border-l border-slate-800 pl-2.5">
            <div className="hidden text-right sm:block">
              <div className="flex items-center justify-end gap-1.5">
                <UserIcon className="h-3 w-3 text-slate-400" aria-hidden="true" />
                <span className="max-w-[120px] truncate text-xs font-medium text-slate-100">
                  {user.username}
                </span>
              </div>
              <span className="block text-[10px] font-medium text-cyan-400">
                {t(getOrgRoleLabelKey(user.orgRole))}
              </span>
            </div>

            <button
              type="button"
              onClick={handleLogout}
              title={t('auth.logout')}
              aria-label={t('auth.logout')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-300"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden md:inline">{t('auth.logout')}</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
}

export default TopBar;
