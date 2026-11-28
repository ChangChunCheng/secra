import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import LoginPage from '@/app/login/page';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import { OrgRole, TeamRole } from '@/lib/gen/v2/common';
import { makeStore } from '@/lib/store';

const replaceMock = vi.fn();

vi.mock('next/navigation', () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: replaceMock,
  }),
  usePathname: () => '/login',
}));

function renderLogin(initialLocale: Locale = 'en') {
  const store = makeStore();
  const view = render(
    <Provider store={store}>
      <I18nProvider initialLocale={initialLocale}>
        <LoginPage />
      </I18nProvider>
    </Provider>,
  );
  return { store, ...view };
}

describe('LoginPage', () => {
  beforeEach(() => {
    window.localStorage.clear();
    replaceMock.mockReset();
    vi.restoreAllMocks();
  });

  it('renders sign-in form and supports live language switching before login', () => {
    renderLogin('en');

    expect(screen.getByRole('heading', { name: 'Sign in to SECRA' })).toBeInTheDocument();
    const localeSelect = screen.getByLabelText('Select interface language');

    fireEvent.change(localeSelect, { target: { value: 'zh-TW' } });
    expect(screen.getByRole('heading', { name: '登入 SECRA' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '登入' })).toBeInTheDocument();

    fireEvent.change(localeSelect, { target: { value: 'ja' } });
    expect(screen.getByRole('heading', { name: 'SECRA にサインイン' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'サインイン' })).toBeInTheDocument();
  });

  it('authenticates via POST /api/v2/auth/login, hydrates teams, and redirects to /', async () => {
    const loginSpy = vi.spyOn(apiClient.auth, 'login').mockResolvedValueOnce({
      accessToken: 'jwt-abc',
      expiresAt: '2026-12-31T00:00:00Z',
      user: {
        id: 'user-1',
        username: 'admin',
        email: 'admin@secra.local',
        orgRole: OrgRole.ORG_ROLE_ADMIN,
        authProvider: 'local',
        locale: 'en',
        timezone: 'UTC',
        disabledAt: undefined,
        createdAt: undefined,
        updatedAt: undefined,
      },
    });

    const getMeSpy = vi.spyOn(apiClient.auth, 'getMe').mockResolvedValueOnce({
      user: {
        id: 'user-1',
        username: 'admin',
        email: 'admin@secra.local',
        orgRole: OrgRole.ORG_ROLE_ADMIN,
        authProvider: 'local',
        locale: 'en',
        timezone: 'UTC',
        disabledAt: undefined,
        createdAt: undefined,
        updatedAt: undefined,
      },
      teams: [
        {
          teamId: 'team-soc',
          teamSlug: 'soc',
          teamName: 'SOC',
          teamRole: TeamRole.TEAM_ROLE_LEAD,
        },
      ],
    });

    const { store } = renderLogin('en');

    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 's3cr3t' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));

    await waitFor(() => {
      expect(replaceMock).toHaveBeenCalledWith('/');
    });

    expect(loginSpy).toHaveBeenCalledWith({ username: 'admin', password: 's3cr3t' });
    expect(getMeSpy).toHaveBeenCalledTimes(1);
    expect(store.getState().auth.isAuthenticated).toBe(true);
    expect(store.getState().team.activeTeamSlug).toBe('soc');
  });

  it('displays localized error message on 401 authentication failure', async () => {
    vi.spyOn(apiClient.auth, 'login').mockRejectedValueOnce(
      new ApiError('invalid credentials', 401),
    );

    renderLogin('zh-TW');

    fireEvent.change(screen.getByLabelText('使用者名稱'), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText('密碼'), { target: { value: 'wrong' } });
    fireEvent.click(screen.getByRole('button', { name: '登入' }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('使用者名稱或密碼不正確。');
    });
    expect(replaceMock).not.toHaveBeenCalled();
  });
});
