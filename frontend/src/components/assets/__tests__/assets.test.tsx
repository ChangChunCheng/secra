import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { TeamAssetsView } from '@/components/assets';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import type { Asset, Exposure } from '@/lib/gen/v2/asset';
import {
  MatchConfidence,
  Severity,
  TeamRole,
  TriageStatus,
} from '@/lib/gen/v2/common';
import { setTeams } from '@/lib/slices/team';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

function makeMockAsset(overrides: Partial<Asset> = {}): Asset {
  return {
    id: 'asset-1',
    teamId: 'team-soc',
    name: 'Edge Firewall Prod-01',
    assetType: 'firmware',
    vendorNorm: 'fortinet',
    productNorm: 'fortios',
    version: '7.4.2',
    cpe: 'cpe:2.3:o:fortinet:fortios:7.4.2:*:*:*:*:*:*:*',
    purl: '',
    keywords: ['vpn', 'edge'],
    sourceFormat: 'manual',
    metadata: undefined,
    createdAt: '2026-04-01T00:00:00Z',
    updatedAt: '2026-04-01T00:00:00Z',
    ...overrides,
  };
}

function makeMockExposures(): Exposure[] {
  return [
    {
      id: 'exp-confirmed-1',
      teamId: 'team-soc',
      assetId: 'asset-1',
      assetName: 'Edge Firewall Prod-01',
      assetVersion: '7.4.2',
      vulnerabilityId: 'vuln-1',
      cveId: 'CVE-2026-1001',
      advisoryId: 'adv-1',
      advisoryTitle: 'FortiOS Auth Bypass',
      severity: Severity.SEVERITY_CRITICAL,
      cvssScore: 9.8,
      isKev: true,
      matchConfidence: MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
      matchedReason: 'Version 7.4.2 within >= 7.0.0, < 7.4.4',
      triageStatus: TriageStatus.TRIAGE_STATUS_NEW,
      firstDetectedAt: '2026-04-10T06:00:00Z',
      lastEvaluatedAt: '2026-04-10T06:00:00Z',
    },
    {
      id: 'exp-potential-1',
      teamId: 'team-soc',
      assetId: 'asset-2',
      assetName: 'Legacy Web Gateway',
      assetVersion: '',
      vulnerabilityId: 'vuln-2',
      cveId: 'CVE-2026-2002',
      advisoryId: 'adv-2',
      advisoryTitle: 'HTTP Proxy Request Smuggling',
      severity: Severity.SEVERITY_HIGH,
      cvssScore: 7.5,
      isKev: false,
      matchConfidence: MatchConfidence.MATCH_CONFIDENCE_POTENTIAL,
      matchedReason: 'Asset lacks version information; product matched',
      triageStatus: TriageStatus.TRIAGE_STATUS_INVESTIGATING,
      firstDetectedAt: '2026-04-11T08:00:00Z',
      lastEvaluatedAt: '2026-04-11T08:00:00Z',
    },
  ];
}

function renderTeamAssets(locale: Locale = 'en', routeSlug = 'soc') {
  const store = makeStore();
  store.dispatch(
    setTeams([
      {
        teamId: 'team-soc',
        teamSlug: 'soc',
        teamName: 'SOC Defense',
        teamRole: TeamRole.TEAM_ROLE_LEAD,
      },
    ]),
  );
  store.dispatch(setTimezone('UTC'));

  return render(
    <Provider store={store}>
      <I18nProvider initialLocale={locale}>
        <TeamAssetsView routeSlug={routeSlug} />
      </I18nProvider>
    </Provider>,
  );
}

describe('TeamAssetsView (View 4)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('supports Asset CRUD (create, edit, delete) and CycloneDX SBOM import with exposure summary', async () => {
    const listSpy = vi
      .spyOn(apiClient.assets, 'list')
      .mockResolvedValue({
        assets: [makeMockAsset()],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '1',
          totalPages: 1,
          nextPageToken: '',
        },
      });

    const createSpy = vi
      .spyOn(apiClient.assets, 'create')
      .mockResolvedValue({
        asset: makeMockAsset({
          id: 'asset-2',
          name: 'OpenSSL Core Lib',
          assetType: 'library',
          vendorNorm: 'openssl',
          productNorm: 'openssl',
          version: '3.0.12',
        }),
      });

    const updateSpy = vi
      .spyOn(apiClient.assets, 'update')
      .mockResolvedValue({
        asset: makeMockAsset({ version: '7.4.4' }),
      });

    const deleteSpy = vi
      .spyOn(apiClient.assets, 'delete')
      .mockResolvedValue({ deleted: true });

    const importSpy = vi
      .spyOn(apiClient.assets, 'import')
      .mockResolvedValue({
        importedCount: 14,
        updatedCount: 2,
        skippedCount: 1,
        exposuresDetected: 3,
        errors: [
          {
            rowIndex: 7,
            identifier: 'mystery-pkg',
            message: 'Missing version; imported as potential-match asset',
          },
        ],
      });

    renderTeamAssets('en');

    await screen.findByText('Edge Firewall Prod-01');
    expect(listSpy).toHaveBeenCalledWith(
      expect.objectContaining({ teamId: 'team-soc' }),
    );

    // Create Asset
    fireEvent.click(screen.getByRole('button', { name: 'Add Asset' }));
    const createModal = screen.getByRole('dialog');
    fireEvent.change(within(createModal).getByLabelText(/Asset Name/i), {
      target: { value: 'OpenSSL Core Lib' },
    });
    fireEvent.change(within(createModal).getByLabelText('Asset Type'), {
      target: { value: 'library' },
    });
    fireEvent.change(within(createModal).getByLabelText('Normalized Vendor'), {
      target: { value: 'openssl' },
    });
    fireEvent.change(within(createModal).getByLabelText('Normalized Product'), {
      target: { value: 'openssl' },
    });
    fireEvent.change(within(createModal).getByLabelText('Version'), {
      target: { value: '3.0.12' },
    });
    fireEvent.click(within(createModal).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          teamId: 'team-soc',
          name: 'OpenSSL Core Lib',
          assetType: 'library',
          vendorNorm: 'openssl',
          productNorm: 'openssl',
          version: '3.0.12',
        }),
      );
    });
    expect(
      await screen.findByText('Asset "OpenSSL Core Lib" created.'),
    ).toBeInTheDocument();

    // Edit Asset
    fireEvent.click(
      screen.getByRole('button', { name: 'Edit Edge Firewall Prod-01' }),
    );
    const editModal = screen.getByRole('dialog');
    fireEvent.change(within(editModal).getByLabelText('Version'), {
      target: { value: '7.4.4' },
    });
    fireEvent.click(within(editModal).getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          teamId: 'team-soc',
          id: 'asset-1',
          version: '7.4.4',
          replaceKeywords: true,
        }),
      );
    });

    // Delete Asset
    fireEvent.click(
      screen.getByRole('button', { name: 'Delete Edge Firewall Prod-01' }),
    );
    const deleteDialog = screen.getByRole('dialog');
    fireEvent.click(
      within(deleteDialog).getByRole('button', { name: 'Delete' }),
    );
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith('team-soc', 'asset-1');
    });

    // CycloneDX SBOM Upload via paste & submit
    fireEvent.click(
      screen.getByRole('button', { name: 'Import Assets / SBOM' }),
    );
    const sbomPayload = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        {
          type: 'library',
          name: 'log4j-core',
          version: '2.14.1',
          purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
        },
      ],
    });
    fireEvent.change(screen.getByLabelText('Or paste raw payload text'), {
      target: { value: sbomPayload },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Batch Import' }));

    await waitFor(() => {
      expect(importSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        format: 'cyclonedx_json',
        payloadText: sbomPayload,
        replaceExisting: false,
      });
    });

    const resultBanner = await screen.findByTestId('asset-import-result');
    expect(resultBanner).toHaveTextContent('Imported: 14');
    expect(resultBanner).toHaveTextContent('Updated: 2');
    expect(resultBanner).toHaveTextContent('Skipped: 1');
    expect(resultBanner).toHaveTextContent('3 Exposures detected');
    expect(resultBanner).toHaveTextContent('mystery-pkg');
  });

  it('groups Team Exposures into Confirmed Affected vs Potential with direct CVE Dossier links', async () => {
    vi.spyOn(apiClient.assets, 'list').mockResolvedValue({
      assets: [makeMockAsset()],
      page: {
        page: 1,
        pageSize: 20,
        totalCount: '1',
        totalPages: 1,
        nextPageToken: '',
      },
    });

    const exposuresSpy = vi
      .spyOn(apiClient.assets, 'listExposures')
      .mockResolvedValue({
        exposures: makeMockExposures(),
        page: {
          page: 1,
          pageSize: 25,
          totalCount: '2',
          totalPages: 1,
          nextPageToken: '',
        },
      });

    renderTeamAssets('en');

    await screen.findByText('Edge Firewall Prod-01');
    fireEvent.click(screen.getByRole('tab', { name: /Team Exposures/i }));

    await waitFor(() => {
      expect(exposuresSpy).toHaveBeenCalledWith(
        expect.objectContaining({ teamId: 'team-soc' }),
      );
    });

    const confirmedGroup = await screen.findByTestId('confirmed-exposures-group');
    const potentialGroup = await screen.findByTestId('potential-exposures-group');

    const confirmedCveLink = within(confirmedGroup).getByRole('link', {
      name: 'CVE-2026-1001',
    });
    expect(confirmedCveLink).toHaveAttribute(
      'href',
      '/vulnerabilities/CVE-2026-1001',
    );
    expect(confirmedGroup).toHaveTextContent('Edge Firewall Prod-01');

    const potentialCveLink = within(potentialGroup).getByRole('link', {
      name: 'CVE-2026-2002',
    });
    expect(potentialCveLink).toHaveAttribute(
      'href',
      '/vulnerabilities/CVE-2026-2002',
    );
    expect(potentialGroup).toHaveTextContent('Legacy Web Gateway');
  });

  it.each([
    {
      locale: 'en' as Locale,
      heading: 'Team Assets & Exposure',
      importBtn: 'Import Assets / SBOM',
    },
    {
      locale: 'zh-TW' as Locale,
      heading: '團隊資產與曝險',
      importBtn: '匯入資產 / SBOM',
    },
    {
      locale: 'ja' as Locale,
      heading: 'チームアセット・エクスポージャー',
      importBtn: 'アセット / SBOM インポート',
    },
  ])(
    'renders Team Assets view in $locale locale',
    async ({ locale, heading, importBtn }) => {
      vi.spyOn(apiClient.assets, 'list').mockResolvedValue({
        assets: [],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '0',
          totalPages: 1,
          nextPageToken: '',
        },
      });

      renderTeamAssets(locale);

      await waitFor(() => {
        expect(
          screen.getByRole('heading', { name: heading }),
        ).toBeInTheDocument();
      });
      expect(
        screen.getAllByRole('button', { name: importBtn }).length,
      ).toBeGreaterThan(0);
    },
  );
});
