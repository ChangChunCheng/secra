import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CveDossierView } from '@/components/intel/CveDossierView';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import {
  MatchConfidence,
  ReviewStatus,
  Severity,
  TeamRole,
  TriageStatus,
  TrustTier,
  VersionScheme,
} from '@/lib/gen/v2/common';
import type { CVEDossier } from '@/lib/gen/v2/vulnerability';
import { setTeams } from '@/lib/slices/team';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(),
}));

function makeMockDossier(): CVEDossier {
  return {
    vulnerability: {
      id: 'vuln-uuid-9999',
      cveId: 'CVE-2026-9999',
      title: 'Critical Command Injection in Enterprise Gateway',
      summary: 'Remote attackers can execute arbitrary commands via crafted HTTP headers.',
      canonicalSeverity: Severity.SEVERITY_CRITICAL,
      canonicalCvssScore: 9.8,
      canonicalCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      canonicalScoreSourceId: 'src-nvd',
      canonicalScoreSourceSlug: 'nvd',
      isKev: true,
      kevSignal: {
        isKev: true,
        dateAdded: '2026-04-02T00:00:00Z',
        dueDate: '2026-04-16T00:00:00Z',
        knownRansomwareCampaignUse: true,
        requiredAction: 'Apply vendor security updates immediately.',
        notes: 'Actively exploited in enterprise edge networks.',
      },
      epssScore: 0.961,
      epssPercentile: 0.995,
      cwes: ['CWE-78'],
      regions: ['US', 'TW', 'JP'],
      sourceSlugs: ['nvd', 'twcert', 'jvn'],
      advisoryCount: 2,
      teamExposureCount: 2,
      teamTriageStatus: TriageStatus.TRIAGE_STATUS_NEW,
      publishedAt: '2026-04-01T00:00:00Z',
      modifiedAt: '2026-04-03T06:00:00Z',
    },
    scoreMatrix: [
      {
        sourceId: 'src-nvd',
        sourceSlug: 'nvd',
        sourceName: 'NVD',
        region: 'US',
        priorityRank: 10,
        advisoryId: 'adv-nvd-1',
        externalId: 'NVD-CVE-2026-9999',
        severity: Severity.SEVERITY_CRITICAL,
        cvssScore: 9.8,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        isCanonical: true,
        publishedAt: '2026-04-01T01:00:00Z',
      },
      {
        sourceId: 'src-twcert',
        sourceSlug: 'twcert',
        sourceName: 'TWCERT/CC',
        region: 'TW',
        priorityRank: 20,
        advisoryId: 'adv-tw-1',
        externalId: 'TVN-202604010',
        severity: Severity.SEVERITY_HIGH,
        cvssScore: 8.8,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
        isCanonical: false,
        publishedAt: '2026-04-02T03:00:00Z',
      },
    ],
    advisories: [
      {
        id: 'adv-tw-1',
        sourceId: 'src-twcert',
        sourceSlug: 'twcert',
        sourceName: 'TWCERT/CC',
        externalId: 'TVN-202604010',
        region: 'TW',
        title: 'TWCERT/CC Gateway Security Advisory',
        summary: 'Local advisory issued for Taiwan enterprise users.',
        contentMarkdown: '### Advisory Body\nRestrict admin interface access.',
        sourceUrl: 'https://www.twcert.org.tw/en/cp-139-9999.html',
        severity: Severity.SEVERITY_HIGH,
        cvssScore: 8.8,
        cvssVector: '',
        remediation: 'Upgrade firmware to 5.1.2.',
        trustTier: TrustTier.TRUST_TIER_OFFICIAL,
        reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
        reviewReason: '',
        submittedByType: 'collector',
        submittedById: '',
        submittedByName: '',
        reviewedById: '',
        cveIds: ['CVE-2026-9999'],
        affectedPackages: [],
        references: [],
        tags: [],
        publishedAt: '2026-04-02T03:00:00Z',
        updatedAt: '2026-04-02T03:00:00Z',
        createdAt: '2026-04-02T03:00:00Z',
      },
      {
        id: 'adv-nvd-1',
        sourceId: 'src-nvd',
        sourceSlug: 'nvd',
        sourceName: 'NVD',
        externalId: 'NVD-CVE-2026-9999',
        region: 'US',
        title: 'NVD Initial Publication',
        summary: 'Initial CVE record published by NVD.',
        contentMarkdown: '',
        sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2026-9999',
        severity: Severity.SEVERITY_CRITICAL,
        cvssScore: 9.8,
        cvssVector: '',
        remediation: '',
        trustTier: TrustTier.TRUST_TIER_OFFICIAL,
        reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
        reviewReason: '',
        submittedByType: 'collector',
        submittedById: '',
        submittedByName: '',
        reviewedById: '',
        cveIds: ['CVE-2026-9999'],
        affectedPackages: [],
        references: [],
        tags: [],
        publishedAt: '2026-04-01T01:00:00Z',
        updatedAt: '2026-04-01T01:00:00Z',
        createdAt: '2026-04-01T01:00:00Z',
      },
    ],
    affectedPackages: [
      {
        id: 'pkg-gw-1',
        advisoryId: 'adv-nvd-1',
        vulnerabilityId: 'vuln-uuid-9999',
        vendorNorm: 'acme',
        productNorm: 'enterprise-gateway',
        cpe: 'cpe:2.3:a:acme:enterprise-gateway:*:*:*:*:*:*:*:*',
        purl: 'pkg:generic/acme/enterprise-gateway',
        ecosystem: 'appliance',
        versionScheme: VersionScheme.VERSION_SCHEME_SEMVER,
        versionStart: '5.0.0',
        versionStartInclusive: true,
        versionEnd: '5.1.2',
        versionEndInclusive: false,
        fixedVersion: '5.1.2',
      },
    ],
    references: [
      {
        id: 'ref-1',
        url: 'https://vendor.example.com/advisories/2026-9999',
        source: 'vendor',
        tags: ['Patch', 'Vendor Advisory'],
      },
    ],
    kevSignal: {
      isKev: true,
      dateAdded: '2026-04-02T00:00:00Z',
      dueDate: '2026-04-16T00:00:00Z',
      knownRansomwareCampaignUse: true,
      requiredAction: 'Apply vendor security updates immediately.',
      notes: 'Actively exploited in enterprise edge networks.',
    },
    epssScore: 0.961,
    epssPercentile: 0.995,
    exposures: [
      {
        id: 'exp-1',
        teamId: 'team-soc',
        assetId: 'asset-1',
        assetName: 'Edge Gateway Prod-01',
        assetVersion: '5.1.0',
        vulnerabilityId: 'vuln-uuid-9999',
        cveId: 'CVE-2026-9999',
        advisoryId: '',
        advisoryTitle: '',
        severity: Severity.SEVERITY_CRITICAL,
        cvssScore: 9.8,
        isKev: true,
        matchConfidence: MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
        matchedReason: 'Version 5.1.0 is within >= 5.0.0, < 5.1.2',
        triageStatus: TriageStatus.TRIAGE_STATUS_NEW,
        firstDetectedAt: '2026-04-02T04:00:00Z',
        lastEvaluatedAt: '2026-04-02T04:00:00Z',
      },
    ],
    triageRecord: {
      id: 'tr-1',
      teamId: 'team-soc',
      vulnerabilityId: 'vuln-uuid-9999',
      advisoryId: '',
      status: TriageStatus.TRIAGE_STATUS_NEW,
      updatedById: 'user-1',
      updatedByName: 'alice',
      updatedAt: '2026-04-02T05:00:00Z',
    },
    triageNotes: [
      {
        id: 'note-1',
        triageRecordId: 'tr-1',
        authorType: 'agent',
        authorId: 'tok-1',
        authorName: 'SOC-Triage-Agent',
        bodyMarkdown: 'Confirmed exposure on **Edge Gateway Prod-01**.',
        createdAt: '2026-04-02T05:10:00Z',
      },
    ],
  };
}

function renderDossier(locale: Locale = 'en') {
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
  store.dispatch(setTimezone('UTC'));

  return render(
    <Provider store={store}>
      <I18nProvider initialLocale={locale}>
        <CveDossierView initialCveId="CVE-2026-9999" />
      </I18nProvider>
    </Provider>,
  );
}

describe('CveDossierView', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders Canonical Score, KEV banner, Score Matrix, Timeline, Packages, and supports updating Triage Status & adding Triage Notes', async () => {
    const dossierSpy = vi
      .spyOn(apiClient.vulnerabilities, 'getDossier')
      .mockResolvedValue({ dossier: makeMockDossier() });

    const updateTriageSpy = vi
      .spyOn(apiClient.vulnerabilities, 'updateTriageStatus')
      .mockResolvedValue({
        triageRecord: {
          id: 'tr-1',
          teamId: 'team-soc',
          vulnerabilityId: 'vuln-uuid-9999',
          advisoryId: '',
          status: TriageStatus.TRIAGE_STATUS_INVESTIGATING,
          updatedById: 'user-2',
          updatedByName: 'bob',
          updatedAt: '2026-04-04T08:00:00Z',
        },
        triageNote: undefined,
      });

    const addNoteSpy = vi
      .spyOn(apiClient.vulnerabilities, 'addTriageNote')
      .mockResolvedValue({
        triageRecord: undefined,
        triageNote: {
          id: 'note-2',
          triageRecordId: 'tr-1',
          authorType: 'user',
          authorId: 'user-2',
          authorName: 'bob',
          bodyMarkdown: 'Emergency maintenance scheduled for **22:00 UTC**.',
          createdAt: '2026-04-04T08:05:00Z',
        },
      });

    renderDossier('en');

    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: 'CVE-2026-9999' }),
      ).toBeInTheDocument();
    });

    expect(dossierSpy).toHaveBeenCalledWith('CVE-2026-9999', 'team-soc');

    // Hero & KEV banner & EPSS & CWE
    expect(screen.getByText('Winning Source: nvd')).toBeInTheDocument();
    expect(
      screen.getByText('CISA Known Exploited Vulnerability (KEV)'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Known Ransomware Campaign Use'),
    ).toBeInTheDocument();
    expect(screen.getByText(/EPSS 96\.1%/)).toBeInTheDocument();
    expect(screen.getByText('CWE-78')).toBeInTheDocument();

    // Score Matrix canonical highlight
    const canonicalRow = screen
      .getByRole('link', { name: 'NVD-CVE-2026-9999' })
      .closest('tr');
    expect(canonicalRow).toHaveAttribute('data-canonical', 'true');
    const secondaryRow = screen
      .getByRole('link', { name: 'TVN-202604010' })
      .closest('tr');
    expect(secondaryRow).toHaveAttribute('data-canonical', 'false');

    // Chronological Timeline (NVD 04-01 before TWCERT 04-02) & expandable Markdown
    const timelineHeadings = screen.getAllByRole('heading', { level: 3 });
    expect(timelineHeadings[0]).toHaveTextContent('NVD Initial Publication');
    expect(timelineHeadings[1]).toHaveTextContent('TWCERT/CC Gateway Security Advisory');

    fireEvent.click(
      screen.getByRole('button', { name: 'Show full Advisory content' }),
    );
    expect(
      screen.getByText('Restrict admin interface access.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Upgrade firmware to 5.1.2.')).toBeInTheDocument();

    // Affected Packages & References
    expect(screen.getByText('enterprise-gateway')).toBeInTheDocument();
    expect(screen.getByText('>= 5.0.0, < 5.1.2')).toBeInTheDocument();
    expect(screen.getByText('5.1.2')).toBeInTheDocument();
    expect(
      screen.getByRole('link', {
        name: 'https://vendor.example.com/advisories/2026-9999',
      }),
    ).toBeInTheDocument();

    // Team Exposure & existing Agent Triage Note (rendered in both exposure list and Markdown bold note)
    expect(screen.getAllByText('Edge Gateway Prod-01')).toHaveLength(2);
    expect(screen.getByText('Confirmed Affected')).toBeInTheDocument();
    expect(screen.getByText('SOC-Triage-Agent')).toBeInTheDocument();

    // Update Triage Status -> Investigating
    fireEvent.click(screen.getByRole('button', { name: 'Investigating' }));
    await waitFor(() => {
      expect(updateTriageSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        vulnerabilityId: 'vuln-uuid-9999',
        advisoryId: '',
        status: TriageStatus.TRIAGE_STATUS_INVESTIGATING,
        noteMarkdown: '',
      });
    });
    expect(await screen.findByText('Triage Status updated')).toBeInTheDocument();

    // Submit a new Triage Note
    const noteInput = screen.getByLabelText('Triage Note');
    fireEvent.change(noteInput, {
      target: { value: 'Emergency maintenance scheduled for **22:00 UTC**.' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add Triage Note' }));

    await waitFor(() => {
      expect(addNoteSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        vulnerabilityId: 'vuln-uuid-9999',
        advisoryId: '',
        bodyMarkdown: 'Emergency maintenance scheduled for **22:00 UTC**.',
      });
    });

    expect(await screen.findByText(/Emergency maintenance scheduled/)).toBeInTheDocument();
  });

  it.each([
    { locale: 'en' as const, matrixTitle: 'Per-Source Score Matrix', triageTitle: 'Team Triage & Notes' },
    { locale: 'zh-TW' as const, matrixTitle: '各情報來源評分比較矩陣', triageTitle: '團隊分流狀態與備註' },
    { locale: 'ja' as const, matrixTitle: 'ソース別スコア比較マトリクス', triageTitle: 'チームトリアージ・ノート' },
  ])('renders CVE Dossier cleanly in $locale locale', async ({ locale, matrixTitle, triageTitle }) => {
    vi.spyOn(apiClient.vulnerabilities, 'getDossier').mockResolvedValue({
      dossier: makeMockDossier(),
    });

    renderDossier(locale);

    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: matrixTitle }),
      ).toBeInTheDocument();
    });
    expect(
      screen.getByRole('heading', { name: triageTitle }),
    ).toBeInTheDocument();
  });
});
