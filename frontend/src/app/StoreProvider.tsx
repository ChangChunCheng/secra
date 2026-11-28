'use client';

import { useState } from 'react';
import { Provider } from 'react-redux';
import { I18nProvider } from '@/i18n';
import { AppShell } from '@/components/layout/AppShell';
import { AuthGuard } from '@/components/layout/AuthGuard';
import { makeStore, useAppSelector, type AppStore } from '@/lib/store';

function AppRuntime({ children }: { children: React.ReactNode }) {
  const userLocale = useAppSelector((state) => state.auth.user?.locale);

  return (
    <I18nProvider userLocale={userLocale}>
      <AuthGuard>
        <AppShell>{children}</AppShell>
      </AuthGuard>
    </I18nProvider>
  );
}

export default function StoreProvider({
  children,
}: {
  children: React.ReactNode;
}) {
  const [store] = useState<AppStore>(() => makeStore());

  return (
    <Provider store={store}>
      <AppRuntime>{children}</AppRuntime>
    </Provider>
  );
}
