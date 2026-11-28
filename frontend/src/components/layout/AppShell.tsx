'use client';

import { usePathname } from 'next/navigation';
import { useI18n } from '@/i18n';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

export interface AppShellProps {
  children: React.ReactNode;
}

export function AppShell({ children }: AppShellProps) {
  const pathname = usePathname();
  const { t } = useI18n();

  const isAuthRoute = pathname === '/login' || pathname?.startsWith('/login/');

  if (isAuthRoute) {
    return <div className="min-h-screen bg-slate-950 text-slate-100">{children}</div>;
  }

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <a
        href="#secra-main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-cyan-500 focus:px-3 focus:py-1.5 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        {t('app.skipToContent')}
      </a>

      <Sidebar />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main
          id="secra-main-content"
          className="flex-1 overflow-x-hidden px-4 py-6 sm:px-6 lg:px-8"
        >
          <div className="mx-auto w-full max-w-7xl">{children}</div>
        </main>
      </div>
    </div>
  );
}

export default AppShell;
