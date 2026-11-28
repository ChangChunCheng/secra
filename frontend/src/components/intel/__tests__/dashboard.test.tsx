import { render, screen, waitFor } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardView } from '@/components/intel/DashboardView';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient, ApiError } from '@/lib/api/client';
import {
  CollectorRunStatus,
  ReviewStatus,
  Severity,
  TeamRole,
  TrustTier,
} from '@/lib/gen/v2/common';
import type { Source } from '@/lib/gen/v2/source';
import type { DashboardStats } from '@/lib/gen/v2/vulnerability';
import { setTeams } from '@/lib/slices/team';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

function makeMockStats(): DashboardStats {
  return {
    totalVulnerabilities: '1482',
    criticalCount: '24',
    highCount: '118',
    kevCount: '9',
    preCveAdvisoryCount: '5',
    pendingReviewCount: '3',
    teamExposureCount: '7',
    teamConfirmedExposureCount: '4',
    recentAdvisories: [
      {
        id: 'adv-tw-1',
        sourceId: 'src-twcert',
        sourceSlug: 'twcert',
        sourceName: 'TWCERT/CC',
        externalId: 'TVN-202604001',
        region: 'TW',
        title: 'Critical Remote Code Execution in Edge Gateway',
        summary: 'Unauthenticated RCE affecting enterprise appliances.',
        contentMarkdown: '## Details\nPatch immediately.',
        sourceUrl: 'https://www.twcert.org.tw/en/cp-139-1234.html',
        severity: Severity.SEVERITY_CRITICAL,
        cvssScore: 9.8,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        remediation: 'Upgrade to v4.2.1.',
        trustTier: TrustTier.TRUST_TIER_OFFICIAL,
        reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
        reviewReason: '',
        submittedByType: 'collector',
        submittedById: '',
        submittedByName: '',
        reviewedById: '',
        cveIds: ['CVE-2026-1001'],
        affectedPackages: [],
        references: [],
        tags: ['rce'],
        publishedAt: '2026-04-10T08:30:00Z',
        updatedAt: '2026-04-10T08:30:00Z',
        createdAt: '2026-04-10T08:30:00Z',
      },
      {
        id: 'adv-jp-precve',
        sourceId: 'src-jvn',
        sourceSlug: 'jvn',
        sourceName: 'JVN',
        externalId: 'JVNDB-2026-000099',
        region: 'JP',
        title: 'Zero-Day Authentication Bypass Under Active Investigation',
        summary: 'Emerging advisory prior to CVE assignment.',
        contentMarkdown: 'Details pending CVE assignment.',
        sourceUrl: 'https://jvn.jp/en/jp/JVN999999/',
        severity: Severity.SEVERITY_HIGH,
        cvssScore: 8.6,
        cvssVector: '',
        remediation: '',
        trustTier: TrustTier.TRUST_TIER_OFFICIAL,
        reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
        reviewReason: '',
        submittedByType: 'collector',
        submittedById: '',
        submittedByName: '',
        reviewedById: '',
        cveIds: [],
        affectedPackages: [],
        references: [],
        tags: ['zero-day'],
        publishedAt: '2026-04-10T09:15:00Z',
        updatedAt: '2026-04-10T09:15:00Z',
        createdAt: '2026-04-10T09:15:00Z',
      },
    ],
    collectorHealth: [
      {
        sourceId: 'src-nvd',
        sourceSlug: 'nvd',
        sourceName: 'NVD API 2.0',
        region: 'US',
        enabled: true,
        lastStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
        lastSuccessAt: '2026-04-10T09:00:00Z',
        lastError: '',
      },
      {
        sourceId: 'src-fortinet',
        sourceSlug: 'fortinet',
        sourceName: 'Fortinet PSIRT',
        region: 'GLOBAL',
        enabled: true,
        lastStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_FAILED,
        lastSuccessAt: '2026-04-09T12:00:00Z',
        lastError: 'HTTP 503 upstream timeout',
      },
      {
        sourceId: 'src-legacy',
        sourceSlug: 'legacy-rss',
        sourceName: 'Legacy Feed',
        region: 'EU',
        enabled: false,
        lastStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_UNSPECIFIED,
        lastSuccessAt: undefined,
        lastError: '',
      },
    ],
  };
}

function makeMockSources(): Source[] {
  return [
    {
      id: 'src-nvd',
      slug: 'nvd',
      name: 'NVD API 2.0',
      category: 'national_cert',
      region: 'US',
      protocol: 'nvd_api',
      trustTier: TrustTier.TRUST_TIER_OFFICIAL,
      priorityRank: 10,
      config: undefined,
      enabled: true,
      builtIn: true,
      cursorState: undefined,
      lastSuccessAt: '2026-04-10T09:00:00Z',
      lastError: '',
      lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
      createdAt: undefined,
      updatedAt: undefined,
    },
  ];
}

function renderDashboard(locale: Locale = 'en', timezone = 'Asia/Taipei') {
  const store = makeStore();
  store.dispatch(
    setTeams([
      {
        teamId: 'team-soc',
        teamSlug: 'soc',
        teamName: 'SOC',
        teamRole: TeamRole.TEAM_ROLE_LEAD,
      },
    ]),
  );
  store.dispatch(setTimezone(timezone));

  return render(
    <Provider store={store}>
      <I18nProvider initialLocale={locale}>
        <DashboardView />
      </I18nProvider>
    </Provider>,
  );
}

describe('DashboardView', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders KPI cards, recent cross-region advisory stream, and collector health strip', async () => {
    const statsSpy = vi
      .spyOn(apiClient.vulnerabilities, 'getDashboardStats')
      .mockResolvedValue({ stats: makeMockStats() });
    const sourcesSpy = vi
      .spyOn(apiClient.sources, 'list')
      .mockResolvedValue({ sources: makeMockSources(), page: undefined });

    renderDashboard('en', 'Asia/Taipei');

    await waitFor(() => {
      expect(screen.getByText('Critical Vulnerabilities')).toBeInTheDocument();
    });

    expect(statsSpy).toHaveBeenCalledWith({
      teamId: 'team-soc',
      recentLimit: 12,
    });
    expect(sourcesSpy).toHaveBeenCalledTimes(1);

    // KPI values & deep links
    expect(screen.getByText('24')).toBeInTheDocument();
    expect(screen.getByText('118')).toBeInTheDocument();
    expect(screen.getByText('9')).toBeInTheDocument();
    expect(screen.getByText('5')).toBeInTheDocument();
    expect(screen.getByText('7')).toBeInTheDocument();

    const criticalLink = screen.getByText('Critical Vulnerabilities').closest('a');
    expect(criticalLink).toHaveAttribute(
      'href',
      '/vulnerabilities?severity=SEVERITY_CRITICAL',
    );
    const kevLink = screen.getByText('Active CISA KEV').closest('a');
    expect(kevLink).toHaveAttribute('href', '/vulnerabilities?kev=true');
    const preCveLink = screen.getByText('Pre-CVE Advisories').closest('a');
    expect(preCveLink).toHaveAttribute('href', '/advisories?tab=pre-cve');
    const exposureLink = screen.getByText('Team Exposures').closest('a');
    expect(exposureLink).toHaveAttribute('href', '/teams/soc/assets');

    // Recent cross-region stream
    expect(
      screen.getByText('Critical Remote Code Execution in Edge Gateway'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: 'CVE-2026-1001' }),
    ).toHaveAttribute('href', '/vulnerabilities/CVE-2026-1001');
    expect(
      screen.getByText('Zero-Day Authentication Bypass Under Active Investigation'),
    ).toBeInTheDocument();
    expect(screen.getAllByText('Pre-CVE Advisory').length).toBeGreaterThanOrEqual(1);

    // Timezone formatting (08:30Z -> 16:30 in Asia/Taipei)
    expect(screen.getByText(/16:30/)).toBeInTheDocument();

    // Collector health strip
    expect(screen.getByText('NVD API 2.0')).toBeInTheDocument();
    expect(screen.getByText('Fortinet PSIRT')).toBeInTheDocument();
    expect(screen.getByText('HTTP 503 upstream timeout')).toBeInTheDocument();
    expect(screen.getByText('Legacy Feed')).toBeInTheDocument();
  });

  it.each([
    { locale: 'en' as const, heading: 'Intel Dashboard', recent: 'Recent Cross-Region Advisories' },
    { locale: 'zh-TW' as const, heading: '情資儀表板', recent: '最新跨區域安全通報' },
    { locale: 'ja' as const, heading: 'インテルダッシュボード', recent: '各地域の最新アドバイザリ' },
  ])('renders dashboard labels cleanly in $locale locale', async ({ locale, heading, recent }) => {
    vi.spyOn(apiClient.vulnerabilities, 'getDashboardStats').mockResolvedValue({
      stats: makeMockStats(),
    });
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: makeMockSources(),
      page: undefined,
    });

    renderDashboard(locale, 'UTC');

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
    });
    expect(screen.getByRole('heading', { name: recent })).toBeInTheDocument();
  });

  it('shows error banner when dashboard stats API fails', async () => {
    vi.spyOn(apiClient.vulnerabilities, 'getDashboardStats').mockRejectedValue(
      new ApiError('Backend unavailable', 503),
    );
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: [],
      page: undefined,
    });

    renderDashboard('en');

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Backend unavailable');
    });
  });
});
