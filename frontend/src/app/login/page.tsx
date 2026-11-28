'use client';

import { useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import { AlertCircle, Loader2, Lock, ShieldCheck, User as UserIcon } from 'lucide-react';
import { LocaleSwitcher } from '@/components/layout/LocaleSwitcher';
import { useI18n } from '@/i18n';
import { clearAuthError, loginThunk } from '@/lib/slices/auth';
import { useAppDispatch, useAppSelector } from '@/lib/store';

export default function LoginPage() {
  const { t } = useI18n();
  const router = useRouter();
  const dispatch = useAppDispatch();

  const { loading, error, sessionExpired } = useAppSelector((state) => state.auth);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setLocalError(null);
    dispatch(clearAuthError());

    const trimmedUsername = username.trim();
    if (!trimmedUsername || !password) {
      setLocalError(t('auth.invalidCredentials'));
      return;
    }

    const result = await dispatch(
      loginThunk({
        username: trimmedUsername,
        password,
      }),
    );

    if (loginThunk.fulfilled.match(result)) {
      router.replace('/');
    } else if (loginThunk.rejected.match(result)) {
      if (result.payload?.status === 401) {
        setLocalError(t('auth.invalidCredentials'));
      } else {
        setLocalError(result.payload?.message || t('auth.loginFailed'));
      }
    }
  };

  const displayError =
    localError || error || (sessionExpired ? t('auth.sessionExpired') : null);

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-slate-950 px-4 py-10 text-slate-100">
      <div className="absolute top-4 right-4">
        <LocaleSwitcher />
      </div>

      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl shadow-slate-950/80">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-400">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-slate-100">
              {t('auth.signInTitle')}
            </h1>
            <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
              {t('app.version')}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">{t('auth.signInSubtitle')}</p>
        </div>

        {displayError && (
          <div
            role="alert"
            className="mb-5 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-3 text-xs text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <span>{displayError}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="login-username"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              {t('auth.usernameLabel')}
            </label>
            <div className="relative">
              <UserIcon
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={t('auth.usernamePlaceholder')}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2.5 pr-3 pl-9 text-sm text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="login-password"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              {t('auth.passwordLabel')}
            </label>
            <div className="relative">
              <Lock
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('auth.passwordPlaceholder')}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2.5 pr-3 pl-9 text-sm text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/40"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>{t('auth.signingIn')}</span>
              </>
            ) : (
              <span>{t('auth.signInButton')}</span>
            )}
          </button>
        </form>

        <div className="mt-6 flex items-center justify-between border-t border-slate-800 pt-4 text-[11px] text-slate-500">
          <span className="font-mono">{t('app.name')}</span>
          <span className="rounded border border-slate-800 bg-slate-950 px-2 py-0.5 text-slate-400">
            {t('auth.localAuthBadge')}
          </span>
        </div>
      </div>
    </div>
  );
}
