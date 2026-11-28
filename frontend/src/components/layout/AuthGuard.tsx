'use client';

import { useEffect } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { Loader2, ShieldCheck } from 'lucide-react';
import { useI18n } from '@/i18n';
import { registerUnauthorizedHandler } from '@/lib/api/client';
import { fetchMeThunk, logout } from '@/lib/slices/auth';
import { hydrateTimezone } from '@/lib/slices/ui';
import { useAppDispatch, useAppSelector } from '@/lib/store';

const PUBLIC_PATHS = ['/login'];

function isPublicPath(pathname: string | null): boolean {
  if (!pathname) {
    return false;
  }
  return PUBLIC_PATHS.some(
    (publicPath) => pathname === publicPath || pathname.startsWith(`${publicPath}/`),
  );
}

export interface AuthGuardProps {
  children: React.ReactNode;
}

export function AuthGuard({ children }: AuthGuardProps) {
  const { t } = useI18n();
  const dispatch = useAppDispatch();
  const router = useRouter();
  const pathname = usePathname();

  const { isAuthenticated, initialized, user } = useAppSelector((state) => state.auth);
  const publicRoute = isPublicPath(pathname);

  useEffect(() => {
    const unsubscribe = registerUnauthorizedHandler(() => {
      dispatch(logout({ expired: true }));
    });
    return unsubscribe;
  }, [dispatch]);

  useEffect(() => {
    if (!initialized) {
      void dispatch(fetchMeThunk());
    }
  }, [dispatch, initialized]);

  useEffect(() => {
    dispatch(hydrateTimezone({ userTimezone: user?.timezone }));
  }, [dispatch, user?.timezone]);

  useEffect(() => {
    if (!initialized) {
      return;
    }

    if (!isAuthenticated && !publicRoute) {
      router.replace('/login');
    } else if (isAuthenticated && publicRoute) {
      router.replace('/');
    }
  }, [initialized, isAuthenticated, publicRoute, router]);

  if (!initialized && !publicRoute) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-300">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
          <ShieldCheck className="h-5 w-5" aria-hidden="true" />
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" aria-hidden="true" />
          <span>{t('common.initializing')}</span>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && !publicRoute) {
    return null;
  }

  return <>{children}</>;
}

export default AuthGuard;
