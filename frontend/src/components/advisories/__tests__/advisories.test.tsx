import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ReviewQueueView,
  SubmitAdvisoryView,
} from '@/components/advisories';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import type { Advisory } from '@/lib/gen/v2/advisory';
import {
  OrgRole,
  ReviewStatus,
  Severity,
  TrustTier,
  VersionScheme,
} from '@/lib/gen/v2/common';
import { setSession } from '@/lib/slices/auth';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

function makeStoreWithRole(orgRole: OrgRole) {
  const store = makeStore();
  store.dispatch(
    setSession({
      token: 'test-token',
      user: {
        id: 'user-1',
        username: 'alice',
        email: 'alice@example.com',
        orgRole,
        authProvider: 'local',
        locale: 'en',
        timezone: 'UTC',
        disabledAt: undefined,
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
    }),
  );
  store.dispatch(setTimezone('UTC'));
  return store;
}

function makePendingAdvisory(overrides: Partial<Advisory> = {}): Advisory {
  return {
    id: 'adv-pending-1',
    sourceId: 'src-agent',
    sourceSlug: 'agent',
    sourceName: 'Agent Submission',
    externalId: 'AGT-2026-0042',
    region: 'TW',
    title: 'Zero-Day RCE in Enterprise SSL VPN',
    summary: 'Unauthenticated attackers can execute arbitrary commands.',
    contentMarkdown: '## Technical Analysis\nExploitation observed via **crafted POST**.',
    sourceUrl: 'https://cert.example.tw/advisories/2026-0042',
    severity: Severity.SEVERITY_CRITICAL,
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediation: 'Disable SSL VPN portal until hotfix 7.4.4 is applied.',
    trustTier: TrustTier.TRUST_TIER_REVIEW_REQUIRED,
    reviewStatus: ReviewStatus.REVIEW_STATUS_PENDING_REVIEW,
    reviewReason: '',
    submittedByType: 'agent',
    submittedById: 'tok-agent-1',
    submittedByName: 'ThreatIntel-Agent',
    reviewedById: '',
    cveIds: [],
    affectedPackages: [
      {
        id: 'pkg-1',
        advisoryId: 'adv-pending-1',
        vulnerabilityId: '',
        vendorNorm: 'fortinet',
        productNorm: 'fortios',
        cpe: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*',
        purl: '',
        ecosystem: 'firmware',
        versionScheme: VersionScheme.VERSION_SCHEME_SEMVER,
        versionStart: '7.0.0',
        versionStartInclusive: true,
        versionEnd: '7.4.4',
        versionEndInclusive: false,
        fixedVersion: '7.4.4',
      },
    ],
    references: [],
    tags: ['zero-day'],
    publishedAt: '2026-04-10T02:00:00Z',
    updatedAt: '2026-04-10T02:00:00Z',
    createdAt: '2026-04-10T02:00:00Z',
    ...overrides,
  };
}

describe('SubmitAdvisoryView (View 3A)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('submits a Pre-CVE Advisory with affected packages, references, and live Markdown preview', async () => {
    const submitSpy = vi
      .spyOn(apiClient.advisories, 'submit')
      .mockResolvedValue({
        advisory: makePendingAdvisory({
          id: 'adv-created-99',
          title: 'Emerging Zero-Day in Edge Firewall',
          reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
          trustTier: TrustTier.TRUST_TIER_TRUSTED,
        }),
      });

    const store = makeStoreWithRole(OrgRole.ORG_ROLE_ANALYST);
    render(
      <Provider store={store}>
        <I18nProvider initialLocale="en">
          <SubmitAdvisoryView />
        </I18nProvider>
      </Provider>,
    );

    // Trust Tier banner for Analyst -> Immediate Publication
    expect(screen.getByTestId('trust-tier-banner')).toHaveTextContent(
      'Trust Tier: Trusted — Immediate Publication',
    );
    // Pre-CVE Advisory hint shown when CVE list is empty
    expect(screen.getByTestId('pre-cve-mode-hint')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Advisory Title/i), {
      target: { value: 'Emerging Zero-Day in Edge Firewall' },
    });
    fireEvent.change(screen.getByLabelText('Summary'), {
      target: { value: 'Active zero-day exploitation reported.' },
    });
    fireEvent.change(screen.getByLabelText('CVSS Score (optional)'), {
      target: { value: '9.4' },
    });
    fireEvent.change(screen.getByLabelText('Tags (comma-separated)'), {
      target: { value: 'zero-day, firewall' },
    });

    // Live Markdown preview updates
    fireEvent.change(screen.getByLabelText('Advisory Content (Markdown)'), {
      target: { value: '## Root Cause\nBuffer overflow in **auth daemon**.' },
    });
    const preview = screen.getByTestId('markdown-live-preview');
    expect(within(preview).getByText('Root Cause')).toBeInTheDocument();
    expect(within(preview).getByText('auth daemon')).toBeInTheDocument();

    // Add Affected Package row
    fireEvent.click(screen.getByRole('button', { name: 'Add Affected Package' }));
    fireEvent.change(screen.getByLabelText('Vendor'), {
      target: { value: 'acme' },
    });
    fireEvent.change(screen.getByLabelText('Product'), {
      target: { value: 'edge-fw' },
    });
    fireEvent.change(screen.getByLabelText('Version Start'), {
      target: { value: '3.0.0' },
    });
    fireEvent.change(screen.getByLabelText('Version End'), {
      target: { value: '3.2.1' },
    });
    fireEvent.change(screen.getByLabelText('Fixed Version'), {
      target: { value: '3.2.2' },
    });

    // Add Reference row
    fireEvent.click(screen.getByRole('button', { name: 'Add Reference' }));
    fireEvent.change(screen.getByLabelText('Reference URL'), {
      target: { value: 'https://vendor.example.com/advisory/edge-fw' },
    });
    fireEvent.change(screen.getByLabelText('Label / Source'), {
      target: { value: 'Vendor Advisory' },
    });

    fireEvent.click(
      screen.getByRole('button', { name: 'Submit & Publish Advisory' }),
    );

    await waitFor(() => {
      expect(submitSpy).toHaveBeenCalledTimes(1);
    });

    const payload = submitSpy.mock.calls[0][0];
    expect(payload.title).toBe('Emerging Zero-Day in Edge Firewall');
    expect(payload.cveIds).toEqual([]);
    expect(payload.cvssScore).toBe(9.4);
    expect(payload.tags).toEqual(['zero-day', 'firewall']);
    expect(payload.affectedPackages).toHaveLength(1);
    expect(payload.affectedPackages?.[0]).toMatchObject({
      vendorNorm: 'acme',
      productNorm: 'edge-fw',
      versionStart: '3.0.0',
      versionEnd: '3.2.1',
      fixedVersion: '3.2.2',
    });
    expect(payload.references).toHaveLength(1);
    expect(payload.references?.[0]).toMatchObject({
      url: 'https://vendor.example.com/advisory/edge-fw',
      source: 'Vendor Advisory',
    });

    const confirmation = await screen.findByTestId('submission-confirmation');
    expect(confirmation).toHaveTextContent('Advisory Published Successfully');
    expect(
      within(confirmation).getByRole('link', { name: 'Open Advisory Detail' }),
    ).toHaveAttribute('href', '/advisories/detail?id=adv-created-99');
  });

  it('shows Review Required banner for Member role and submits linked CVE IDs to Review Queue', async () => {
    const submitSpy = vi
      .spyOn(apiClient.advisories, 'submit')
      .mockResolvedValue({
        advisory: makePendingAdvisory({
          id: 'adv-queued-7',
          title: 'Internal CVE Report',
          cveIds: ['CVE-2026-5555'],
          reviewStatus: ReviewStatus.REVIEW_STATUS_PENDING_REVIEW,
        }),
      });

    const store = makeStoreWithRole(OrgRole.ORG_ROLE_MEMBER);
    render(
      <Provider store={store}>
        <I18nProvider initialLocale="en">
          <SubmitAdvisoryView />
        </I18nProvider>
      </Provider>,
    );

    expect(screen.getByTestId('trust-tier-banner')).toHaveTextContent(
      'Trust Tier: Review Required — Enters Review Queue',
    );

    fireEvent.change(screen.getByLabelText(/Advisory Title/i), {
      target: { value: 'Internal CVE Report' },
    });
    fireEvent.change(screen.getByLabelText('Linked CVE IDs (0..N)'), {
      target: { value: 'cve-2026-5555' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add CVE' }));

    expect(screen.queryByTestId('pre-cve-mode-hint')).not.toBeInTheDocument();
    expect(screen.getByText('CVE-2026-5555')).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', { name: 'Submit to Review Queue' }),
    );

    await waitFor(() => {
      expect(submitSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Internal CVE Report',
          cveIds: ['CVE-2026-5555'],
        }),
      );
    });

    const confirmation = await screen.findByTestId('submission-confirmation');
    expect(confirmation).toHaveTextContent(
      'Advisory Submitted to Review Queue',
    );
    expect(
      within(confirmation).getByRole('link', { name: 'Open Review Queue' }),
    ).toHaveAttribute('href', '/advisories/review');
  });
});

describe('ReviewQueueView (View 3B)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('allows Analyst/Admin to expand Markdown and Approve & Publish or Reject with review note', async () => {
    const listSpy = vi
      .spyOn(apiClient.advisories, 'listReviewQueue')
      .mockResolvedValueOnce({
        advisories: [
          makePendingAdvisory(),
          makePendingAdvisory({
            id: 'adv-pending-2',
            title: 'Unverified Blog Rumor',
            submittedByType: 'user',
            submittedByName: 'bob',
            cveIds: ['CVE-2026-8888'],
          }),
        ],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '2',
          totalPages: 1,
          nextPageToken: '',
        },
      })
      .mockResolvedValueOnce({
        advisories: [
          makePendingAdvisory({
            id: 'adv-pending-2',
            title: 'Unverified Blog Rumor',
            submittedByType: 'user',
            submittedByName: 'bob',
            cveIds: ['CVE-2026-8888'],
          }),
        ],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '1',
          totalPages: 1,
          nextPageToken: '',
        },
      })
      .mockResolvedValue({
        advisories: [],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '0',
          totalPages: 1,
          nextPageToken: '',
        },
      });

    const reviewSpy = vi
      .spyOn(apiClient.advisories, 'review')
      .mockResolvedValue({
        advisory: makePendingAdvisory({
          reviewStatus: ReviewStatus.REVIEW_STATUS_PUBLISHED,
        }),
      });

    const store = makeStoreWithRole(OrgRole.ORG_ROLE_ADMIN);
    render(
      <Provider store={store}>
        <I18nProvider initialLocale="en">
          <ReviewQueueView />
        </I18nProvider>
      </Provider>,
    );

    const firstCard = await screen.findByTestId('review-item-adv-pending-1');
    expect(firstCard).toHaveTextContent('Agent: ThreatIntel-Agent');
    expect(firstCard).toHaveTextContent('Pre-CVE Advisory');

    // Expand Markdown body
    fireEvent.click(
      within(firstCard).getByRole('button', { name: 'Expand Markdown Body' }),
    );
    expect(within(firstCard).getByText('crafted POST')).toBeInTheDocument();

    // Approve & Publish first item
    fireEvent.click(
      within(firstCard).getByRole('button', { name: 'Approve & Publish' }),
    );
    const approveDialog = screen.getByRole('dialog');
    fireEvent.change(within(approveDialog).getByLabelText(/Review Note/i), {
      target: { value: 'Verified against vendor advisory.' },
    });
    fireEvent.click(
      within(approveDialog).getByRole('button', {
        name: 'Confirm Approve & Publish',
      }),
    );

    await waitFor(() => {
      expect(reviewSpy).toHaveBeenCalledWith({
        id: 'adv-pending-1',
        approve: true,
        reason: 'Verified against vendor advisory.',
      });
    });
    expect(
      await screen.findByText(
        'Advisory "Zero-Day RCE in Enterprise SSL VPN" approved and published.',
      ),
    ).toBeInTheDocument();

    // Reject second item
    const secondCard = await screen.findByTestId('review-item-adv-pending-2');
    fireEvent.click(within(secondCard).getByRole('button', { name: 'Reject' }));
    const rejectDialog = screen.getByRole('dialog');
    fireEvent.change(within(rejectDialog).getByLabelText(/Review Note/i), {
      target: { value: 'Duplicate of existing NVD advisory.' },
    });
    fireEvent.click(
      within(rejectDialog).getByRole('button', { name: 'Confirm Reject' }),
    );

    await waitFor(() => {
      expect(reviewSpy).toHaveBeenCalledWith({
        id: 'adv-pending-2',
        approve: false,
        reason: 'Duplicate of existing NVD advisory.',
      });
    });
    expect(listSpy).toHaveBeenCalledTimes(3);
  });

  it('shows read-only info banner and hides approve/reject actions for Member role', async () => {
    vi.spyOn(apiClient.advisories, 'listReviewQueue').mockResolvedValue({
      advisories: [makePendingAdvisory()],
      page: {
        page: 1,
        pageSize: 20,
        totalCount: '1',
        totalPages: 1,
        nextPageToken: '',
      },
    });

    const store = makeStoreWithRole(OrgRole.ORG_ROLE_MEMBER);
    render(
      <Provider store={store}>
        <I18nProvider initialLocale="en">
          <ReviewQueueView />
        </I18nProvider>
      </Provider>,
    );

    await screen.findByTestId('review-item-adv-pending-1');
    expect(screen.getByTestId('review-readonly-banner')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Approve & Publish' }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Reject' }),
    ).not.toBeInTheDocument();
  });

  it.each([
    {
      locale: 'en' as Locale,
      submitHeading: 'Submit Advisory',
      reviewHeading: 'Review Queue',
    },
    {
      locale: 'zh-TW' as Locale,
      submitHeading: '提交安全通報',
      reviewHeading: '審核佇列',
    },
    {
      locale: 'ja' as Locale,
      submitHeading: 'アドバイザリ投稿',
      reviewHeading: 'レビューキュー',
    },
  ])(
    'renders Submit Advisory & Review Queue in $locale locale',
    async ({ locale, submitHeading, reviewHeading }) => {
      vi.spyOn(apiClient.advisories, 'listReviewQueue').mockResolvedValue({
        advisories: [],
        page: {
          page: 1,
          pageSize: 20,
          totalCount: '0',
          totalPages: 1,
          nextPageToken: '',
        },
      });

      const store = makeStoreWithRole(OrgRole.ORG_ROLE_ANALYST);
      const { unmount } = render(
        <Provider store={store}>
          <I18nProvider initialLocale={locale}>
            <SubmitAdvisoryView />
          </I18nProvider>
        </Provider>,
      );
      expect(
        screen.getByRole('heading', { name: submitHeading }),
      ).toBeInTheDocument();
      unmount();

      render(
        <Provider store={store}>
          <I18nProvider initialLocale={locale}>
            <ReviewQueueView />
          </I18nProvider>
        </Provider>,
      );
      await waitFor(() => {
        expect(
          screen.getByRole('heading', { name: reviewHeading }),
        ).toBeInTheDocument();
      });
    },
  );
});
