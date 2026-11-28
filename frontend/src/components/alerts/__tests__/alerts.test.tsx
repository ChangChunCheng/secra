import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Provider } from 'react-redux';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ChannelFormModal, TeamAlertsView } from '@/components/alerts';
import { I18nProvider, type Locale } from '@/i18n';
import { apiClient } from '@/lib/api/client';
import type {
  AlertDelivery,
  AlertRule,
  NotificationChannel,
} from '@/lib/gen/v2/alert';
import {
  ChannelType,
  DeliveryMode,
  MatchConfidence,
  Severity,
  TeamRole,
} from '@/lib/gen/v2/common';
import { setTeams } from '@/lib/slices/team';
import { setTimezone } from '@/lib/slices/ui';
import { makeStore } from '@/lib/store';

function makeMockChannel(
  overrides: Partial<NotificationChannel> = {},
): NotificationChannel {
  return {
    id: 'ch-slack-1',
    teamId: 'team-soc',
    name: 'SOC Slack Critical',
    channelType: ChannelType.CHANNEL_TYPE_SLACK,
    config: {
      webhook_url: 'https://hooks.slack.com/services/T000/B000/XXXX',
      channel: '#soc-alerts',
    },
    enabled: true,
    createdAt: '2026-04-01T00:00:00Z',
    updatedAt: '2026-04-01T00:00:00Z',
    ...overrides,
  };
}

function makeMockRule(overrides: Partial<AlertRule> = {}): AlertRule {
  return {
    id: 'rule-1',
    teamId: 'team-soc',
    name: 'Confirmed Critical Team Exposures',
    conditions: {
      matchTeamAssets: true,
      minMatchConfidence: MatchConfidence.MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
      minSeverity: Severity.SEVERITY_CRITICAL,
      kevOnly: true,
      regions: ['TW', 'US'],
      sourceSlugs: ['cisa-kev'],
      includePreCve: true,
    },
    channelIds: ['ch-slack-1'],
    deliveryMode: DeliveryMode.DELIVERY_MODE_IMMEDIATE,
    digestCron: '',
    timezone: 'Asia/Taipei',
    enabled: true,
    createdAt: '2026-04-01T00:00:00Z',
    updatedAt: '2026-04-01T00:00:00Z',
    ...overrides,
  };
}

function makeMockDeliveries(): AlertDelivery[] {
  return [
    {
      id: 'deliv-1',
      alertRuleId: 'rule-1',
      alertRuleName: 'Confirmed Critical Team Exposures',
      channelId: 'ch-slack-1',
      channelName: 'SOC Slack Critical',
      channelType: ChannelType.CHANNEL_TYPE_SLACK,
      dedupKey: 'dedup-1',
      status: 'sent',
      attemptCount: 1,
      lastError: '',
      sentAt: '2026-04-12T09:15:00Z',
      createdAt: '2026-04-12T09:14:58Z',
    },
    {
      id: 'deliv-2',
      alertRuleId: 'rule-1',
      alertRuleName: 'Confirmed Critical Team Exposures',
      channelId: 'ch-wh-2',
      channelName: 'SOAR HMAC Webhook',
      channelType: ChannelType.CHANNEL_TYPE_WEBHOOK,
      dedupKey: 'dedup-2',
      status: 'failed',
      attemptCount: 3,
      lastError: 'HTTP 502 Bad Gateway from automation.example.com',
      sentAt: undefined,
      createdAt: '2026-04-12T09:20:00Z',
    },
    {
      id: 'deliv-3',
      alertRuleId: 'rule-1',
      alertRuleName: 'Confirmed Critical Team Exposures',
      channelId: 'ch-email-3',
      channelName: 'Executive Digest Email',
      channelType: ChannelType.CHANNEL_TYPE_EMAIL,
      dedupKey: 'dedup-3',
      status: 'skipped',
      attemptCount: 0,
      lastError: '',
      sentAt: undefined,
      createdAt: '2026-04-12T09:25:00Z',
    },
  ];
}

function makeAlertStore() {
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
  store.dispatch(setTimezone('Asia/Taipei'));
  return store;
}

describe('ChannelFormModal — all 5 Notification Channel types', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('dynamically adapts form fields for Email, Slack, Teams, Discord, and HMAC Webhook', async () => {
    const createSpy = vi
      .spyOn(apiClient.alerts, 'createChannel')
      .mockResolvedValue({
        channel: makeMockChannel({
          id: 'ch-wh-new',
          name: 'SOAR HMAC Webhook',
          channelType: ChannelType.CHANNEL_TYPE_WEBHOOK,
        }),
      });
    const onSaved = vi.fn();

    render(
      <I18nProvider initialLocale="en">
        <ChannelFormModal
          teamId="team-soc"
          editingChannel={null}
          onClose={vi.fn()}
          onSaved={onSaved}
        />
      </I18nProvider>,
    );

    const typeSelect = screen.getByLabelText('Channel Type');

    // 1. Email (SMTP)
    fireEvent.change(typeSelect, {
      target: { value: ChannelType.CHANNEL_TYPE_EMAIL },
    });
    expect(
      screen.getByLabelText(/Recipients \(comma-separated\)/i),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('SMTP Host')).toBeInTheDocument();
    expect(screen.getByLabelText('Encryption')).toBeInTheDocument();

    // 2. Slack
    fireEvent.change(typeSelect, {
      target: { value: ChannelType.CHANNEL_TYPE_SLACK },
    });
    expect(screen.getByLabelText(/Slack Webhook URL/i)).toBeInTheDocument();
    expect(
      screen.getByLabelText('Channel Override (optional)'),
    ).toBeInTheDocument();

    // 3. Microsoft Teams
    fireEvent.change(typeSelect, {
      target: { value: ChannelType.CHANNEL_TYPE_TEAMS },
    });
    expect(
      screen.getByLabelText(/Microsoft Teams Incoming Webhook URL/i),
    ).toBeInTheDocument();

    // 4. Discord
    fireEvent.change(typeSelect, {
      target: { value: ChannelType.CHANNEL_TYPE_DISCORD },
    });
    expect(screen.getByLabelText(/Discord Webhook URL/i)).toBeInTheDocument();
    expect(
      screen.getByLabelText('Bot Username Override (optional)'),
    ).toBeInTheDocument();

    // 5. Generic HMAC Webhook & submit
    fireEvent.change(typeSelect, {
      target: { value: ChannelType.CHANNEL_TYPE_WEBHOOK },
    });
    expect(screen.getByText(/X-SECRA-Signature: sha256=/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Channel Name/i), {
      target: { value: 'SOAR HMAC Webhook' },
    });
    fireEvent.change(screen.getByLabelText(/Target Webhook URL/i), {
      target: { value: 'https://soar.example.com/hooks/secra' },
    });
    fireEvent.change(
      screen.getByLabelText('HMAC-SHA256 Signing Secret (optional)'),
      { target: { value: 'super-secret-hmac' } },
    );

    fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith({
        teamId: 'team-soc',
        name: 'SOAR HMAC Webhook',
        channelType: ChannelType.CHANNEL_TYPE_WEBHOOK,
        config: {
          url: 'https://soar.example.com/hooks/secra',
          secret: 'super-secret-hmac',
        },
        enabled: true,
      });
    });
    expect(onSaved).toHaveBeenCalledTimes(1);
  });
});

describe('TeamAlertsView (View 5)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('runs one-click Test Send, creates an Alert Rule with digest schedule, and renders Delivery History', async () => {
    vi.spyOn(apiClient.alerts, 'listChannels').mockResolvedValue({
      channels: [makeMockChannel()],
      page: undefined,
    });
    vi.spyOn(apiClient.alerts, 'listRules').mockResolvedValue({
      rules: [makeMockRule()],
      page: undefined,
    });
    const testSpy = vi
      .spyOn(apiClient.alerts, 'testChannel')
      .mockResolvedValue({
        success: true,
        message: 'Slack accepted block kit payload',
        latencyMs: 142,
      });
    const createRuleSpy = vi
      .spyOn(apiClient.alerts, 'createRule')
      .mockResolvedValue({
        rule: makeMockRule({
          id: 'rule-digest-2',
          name: 'Daily TW & JP Digest',
          deliveryMode: DeliveryMode.DELIVERY_MODE_DIGEST,
          digestCron: '0 9 * * *',
        }),
      });
    const deliveriesSpy = vi
      .spyOn(apiClient.alerts, 'listDeliveries')
      .mockResolvedValue({
        deliveries: makeMockDeliveries(),
        page: {
          page: 1,
          pageSize: 25,
          totalCount: '3',
          totalPages: 1,
          nextPageToken: '',
        },
      });

    const store = makeAlertStore();
    render(
      <Provider store={store}>
        <I18nProvider initialLocale="en">
          <TeamAlertsView routeSlug="soc" />
        </I18nProvider>
      </Provider>,
    );

    // One-click Test Send on Channels tab
    const channelCard = await screen.findByTestId('channel-card-ch-slack-1');
    fireEvent.click(
      within(channelCard).getByRole('button', { name: 'Test Send' }),
    );

    await waitFor(() => {
      expect(testSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          teamId: 'team-soc',
          id: 'ch-slack-1',
        }),
      );
    });
    expect(
      await screen.findByTestId('channel-test-result-ch-slack-1'),
    ).toHaveTextContent('Test alert delivered (142ms): Slack accepted block kit payload');

    // Switch to Alert Rules tab & create Digest rule
    fireEvent.click(screen.getByRole('tab', { name: /Alert Rules/i }));
    await screen.findByText('Confirmed Critical Team Exposures');

    fireEvent.click(screen.getByRole('button', { name: 'Create Alert Rule' }));
    const ruleModal = screen.getByRole('dialog');
    fireEvent.change(within(ruleModal).getByLabelText(/Rule Name/i), {
      target: { value: 'Daily TW & JP Digest' },
    });
    fireEvent.click(within(ruleModal).getByRole('button', { name: 'TW' }));
    fireEvent.click(within(ruleModal).getByRole('button', { name: 'JP' }));
    fireEvent.change(
      within(ruleModal).getByLabelText(/Source Slugs/i),
      { target: { value: 'twcert, jvn' } },
    );
    fireEvent.click(within(ruleModal).getByLabelText(/SOC Slack Critical/i));
    fireEvent.click(
      within(ruleModal).getByRole('button', { name: /Scheduled Digest/i }),
    );
    fireEvent.click(
      within(ruleModal).getByRole('button', { name: 'Weekly Mon 09:00' }),
    );
    fireEvent.click(within(ruleModal).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createRuleSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          teamId: 'team-soc',
          name: 'Daily TW & JP Digest',
          channelIds: ['ch-slack-1'],
          deliveryMode: DeliveryMode.DELIVERY_MODE_DIGEST,
          digestCron: '0 9 * * 1',
          timezone: 'Asia/Taipei',
          conditions: expect.objectContaining({
            matchTeamAssets: true,
            regions: ['TW', 'JP'],
            sourceSlugs: ['twcert', 'jvn'],
            includePreCve: true,
          }),
        }),
      );
    });

    // Switch to Delivery History tab
    fireEvent.click(screen.getByRole('tab', { name: /Delivery History/i }));
    await waitFor(() => {
      expect(deliveriesSpy).toHaveBeenCalledWith(
        expect.objectContaining({ teamId: 'team-soc' }),
      );
    });

    const deliveryTable = await screen.findByRole('table');
    expect(
      within(deliveryTable).getByText('SOC Slack Critical'),
    ).toBeInTheDocument();
    expect(
      within(deliveryTable).getByText('SOAR HMAC Webhook'),
    ).toBeInTheDocument();
    expect(
      within(deliveryTable).getByText('Executive Digest Email'),
    ).toBeInTheDocument();
    expect(
      within(deliveryTable).getByText(
        'HTTP 502 Bad Gateway from automation.example.com',
      ),
    ).toBeInTheDocument();
    expect(within(deliveryTable).getByText('Sent')).toBeInTheDocument();
    expect(within(deliveryTable).getByText('Failed')).toBeInTheDocument();
    expect(within(deliveryTable).getByText('Skipped')).toBeInTheDocument();
  });

  it.each([
    {
      locale: 'en' as Locale,
      heading: 'Alert Rules & Channels',
      channelsTab: /Notification Channels/i,
      rulesTab: /Alert Rules/i,
      deliveriesTab: /Delivery History/i,
    },
    {
      locale: 'zh-TW' as Locale,
      heading: '告警規則與通知管道',
      channelsTab: /通知管道/i,
      rulesTab: /告警規則/i,
      deliveriesTab: /派送紀錄/i,
    },
    {
      locale: 'ja' as Locale,
      heading: 'アラートルール・通知チャネル',
      channelsTab: /通知チャネル/i,
      rulesTab: /アラートルール/i,
      deliveriesTab: /配信履歴/i,
    },
  ])(
    'renders Team Alerts view in $locale locale',
    async ({ locale, heading, channelsTab, rulesTab, deliveriesTab }) => {
      vi.spyOn(apiClient.alerts, 'listChannels').mockResolvedValue({
        channels: [],
        page: undefined,
      });
      vi.spyOn(apiClient.alerts, 'listRules').mockResolvedValue({
        rules: [],
        page: undefined,
      });

      const store = makeAlertStore();
      render(
        <Provider store={store}>
          <I18nProvider initialLocale={locale}>
            <TeamAlertsView routeSlug="soc" />
          </I18nProvider>
        </Provider>,
      );

      await waitFor(() => {
        expect(
          screen.getByRole('heading', { name: heading }),
        ).toBeInTheDocument();
      });
      expect(screen.getByRole('tab', { name: channelsTab })).toBeInTheDocument();
      expect(screen.getByRole('tab', { name: rulesTab })).toBeInTheDocument();
      expect(
        screen.getByRole('tab', { name: deliveriesTab }),
      ).toBeInTheDocument();
    },
  );
});
