import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AdvisoryExplorerView } from '@/components/intel/AdvisoryExplorerView';
import { VulnerabilityExplorerView } from '@/components/intel/VulnerabilityExplorerView';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import {
  CollectorRunStatus,
  ReviewStatus,
  Severity,
  TeamRole,
  TriageStatus,
  TrustTier,
  VersionScheme,
} from '@/lib/gen/v2/common';
import type { Source } from '@/lib/gen/v2/source';
import type { Vulnerability } from '@/lib/gen/v2/vulnerability';
import { setTeams } from '@/lib/slices/team';
import { makeStore } from '@/lib/store';

let mockSearchParams = new URLSearchParams();

vi.mock('next/navigation', () => ({
  useSearchParams: () => mockSearchParams,
}));

const mockSources: Source[] = [
  {
    id: 'src-twcert',
    slug: 'twcert',
    name: 'TWCERT/CC',
    category: 'national_cert',
    region: 'TW',
    protocol: 'rss',
    trustTier: TrustTier.TRUST_TIER_OFFICIAL,
    priorityRank: 20,
    config: undefined,
    enabled: true,
    builtIn: true,
    cursorState: undefined,
    lastSuccessAt: undefined,
    lastError: '',
    lastRunStatus: CollectorRunStatus.COLLECTOR_RUN_STATUS_SUCCEEDED,
    createdAt: undefined,
    updatedAt: undefined,
  },
];

const mockVuln: Vulnerability = {
  id: 'vuln-1',
  cveId: 'CVE-2026-2048',
  title: 'FortiOS SSL-VPN Heap Overflow',
  summary: 'Allows remote unauthenticated code execution.',
  canonicalSeverity: Severity.SEVERITY_CRITICAL,
  canonicalCvssScore: 9.8,
  canonicalCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  canonicalScoreSourceId: 'src-nvd',
  canonicalScoreSourceSlug: 'nvd',
  isKev: true,
  kevSignal: {
    isKev: true,
    dateAdded: '2026-04-02T00:00:00Z',
    dueDate: '2026-04-23T00:00:00Z',
    knownRansomwareCampaignUse: true,
    requiredAction: 'Apply vendor patch.',
    notes: '',
  },
  epssScore: 0.942,
  epssPercentile: 0.99,
  cwes: ['CWE-787'],
  regions: ['US', 'TW'],
  sourceSlugs: ['nvd', 'twcert'],
  advisoryCount: 2,
  teamExposureCount: 3,
  teamTriageStatus: TriageStatus.TRIAGE_STATUS_INVESTIGATING,
  publishedAt: '2026-04-01T10:00:00Z',
  modifiedAt: '2026-04-03T12:00:00Z',
};

const mockPreCveAdvisory: Advisory = {
  id: 'adv-pre-1',
  sourceId: 'src-twcert',
  sourceSlug: 'twcert',
  sourceName: 'TWCERT/CC',
  externalId: 'TVN-202604099',
  region: 'TW',
  title: 'Emerging Router Zero-Day Advisory (Pre-CVE)',
  summary: 'Active exploitation observed prior to CVE assignment.',
  contentMarkdown: '### Technical Analysis\nDisable WAN management immediately.',
  sourceUrl: 'https://www.twcert.org.tw/tw/cp-132-9999.html',
  severity: Severity.SEVERITY_CRITICAL,
  cvssScore: 9.6,
  cvssVector: '',
  remediation: 'Apply emergency hotfix package.',
  trustTier: TrustTier.TRUST_TIER_OFFICIAL,
  reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
  reviewReason: '',
  submittedByType: 'collector',
  submittedById: '',
  submittedByName: '',
  reviewedById: '',
  cveIds: [],
  affectedPackages: [
    {
      id: 'pkg-1',
      advisoryId: 'adv-pre-1',
      vulnerabilityId: '',
      vendorNorm: 'acme',
      productNorm: 'edge-router',
      cpe: 'cpe:2.3:o:acme:edge-router:*:*:*:*:*:*:*:*',
      purl: '',
      ecosystem: 'firmware',
      versionScheme: VersionScheme.VERSION_SCHEME_SEMVER,
      versionStart: '2.0.0',
      versionStartInclusive: true,
      versionEnd: '2.4.1',
      versionEndInclusive: false,
      fixedVersion: '2.4.1',
    },
  ],
  references: [],
  tags: ['zero-day', 'router'],
  publishedAt: '2026-04-11T05:00:00Z',
  updatedAt: '2026-04-11T05:00:00Z',
  createdAt: '2026-04-11T05:00:00Z',
};

function renderWithProviders(ui: React.ReactElement, locale: Locale = 'en') {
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

  return render(
    <Provider store={store}>
      <I18nProvider initialLocale={locale}>{ui}</I18nProvider>
    </Provider>,
  );
}

describe('VulnerabilityExplorerView', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    mockSearchParams = new URLSearchParams();
  });

  it('syncs ?q= query param and executes multi-facet search filters', async () => {
    mockSearchParams = new URLSearchParams('q=FortiOS');

    const searchSpy = vi
      .spyOn(apiClient.vulnerabilities, 'search')
      .mockResolvedValue({
        vulnerabilities: [mockVuln],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '1',
          totalPages: 1,
          nextPageToken: '',
        },
      });
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: mockSources,
      page: undefined,
    });

    renderWithProviders(<VulnerabilityExplorerView />, 'en');

    await waitFor(() => {
      expect(screen.getByRole('link', { name: 'CVE-2026-2048' })).toBeInTheDocument();
    });

    expect(searchSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        query: 'FortiOS',
        teamId: 'team-soc',
      }),
    );

    // Toggle CRITICAL severity, CISA KEV only, Exposed in active Team, and Region TW
    fireEvent.click(screen.getByRole('button', { name: 'Critical' }));
    fireEvent.click(screen.getByRole('button', { name: 'CISA KEV only' }));
    fireEvent.click(
      screen.getByRole('button', { name: 'Exposed in active Team' }),
    );
    fireEvent.change(screen.getByLabelText('Region'), {
      target: { value: 'TW' },
    });

    await waitFor(() => {
      expect(searchSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          query: 'FortiOS',
          severities: [Severity.SEVERITY_CRITICAL],
          isKev: true,
          regions: ['TW'],
          onlyExposed: true,
          teamId: 'team-soc',
        }),
      );
    });

    // Vendor & Product submission
    fireEvent.change(screen.getByPlaceholderText('e.g. cisco, fortinet'), {
      target: { value: 'fortinet' },
    });
    fireEvent.change(screen.getByPlaceholderText('e.g. openssl, fortios'), {
      target: { value: 'fortios' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() => {
      expect(searchSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          vendor: 'fortinet',
          product: 'fortios',
        }),
      );
    });
  });

  it.each([
    { locale: 'en' as const, heading: 'Vulnerability Explorer' },
    { locale: 'zh-TW' as const, heading: '漏洞探索' },
    { locale: 'ja' as const, heading: '脆弱性エクスプローラー' },
  ])('renders Vulnerability Explorer in $locale locale', async ({ locale, heading }) => {
    vi.spyOn(apiClient.vulnerabilities, 'search').mockResolvedValue({
      vulnerabilities: [mockVuln],
      page: undefined,
    });
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: [],
      page: undefined,
    });

    renderWithProviders(<VulnerabilityExplorerView />, locale);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
    });
  });
});

describe('AdvisoryExplorerView', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    mockSearchParams = new URLSearchParams();
  });

  it('switches to Pre-CVE tab (hasCve=false) and opens Advisory detail drawer', async () => {
    const listSpy = vi
      .spyOn(apiClient.advisories, 'list')
      .mockResolvedValue({
        advisories: [mockPreCveAdvisory],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '1',
          totalPages: 1,
          nextPageToken: '',
        },
      });
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: mockSources,
      page: undefined,
    });

    renderWithProviders(<AdvisoryExplorerView />, 'en');

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(
        expect.objectContaining({ hasCve: undefined }),
      );
    });

    // Switch to Pre-CVE Advisories tab
    const preCveTab = screen.getByRole('tab', { name: 'Pre-CVE Advisories' });
    fireEvent.click(preCveTab);

    await waitFor(() => {
      expect(listSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({ hasCve: false }),
      );
    });
    expect(preCveTab).toHaveAttribute('aria-selected', 'true');

    // Open Advisory detail drawer
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Emerging Router Zero-Day Advisory (Pre-CVE)',
      }),
    );

    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Technical Analysis');
    expect(dialog).toHaveTextContent('Disable WAN management immediately.');
    expect(dialog).toHaveTextContent('Apply emergency hotfix package.');
    expect(dialog).toHaveTextContent('edge-router');
  });

  it.each([
    { locale: 'en' as const, tabLabel: 'Pre-CVE Advisories' },
    { locale: 'zh-TW' as const, tabLabel: '未編號安全通報 (Pre-CVE)' },
    { locale: 'ja' as const, tabLabel: 'CVE未割当アドバイザリ (Pre-CVE)' },
  ])('renders Advisory Explorer tabs in $locale locale', async ({ locale, tabLabel }) => {
    vi.spyOn(apiClient.advisories, 'list').mockResolvedValue({
      advisories: [],
      page: undefined,
    });
    vi.spyOn(apiClient.sources, 'list').mockResolvedValue({
      sources: [],
      page: undefined,
    });

    renderWithProviders(<AdvisoryExplorerView />, locale);

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: tabLabel })).toBeInTheDocument();
    });
  });
});
