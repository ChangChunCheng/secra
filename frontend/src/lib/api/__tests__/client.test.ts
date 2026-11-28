import { describe, expect, it, vi } from 'vitest';
import { ApiError, createApiClient } from '@/lib/api/client';
import { ChannelType, Severity, TriageStatus } from '@/lib/gen/v2/common';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('secra.v2 API client', () => {
  it('attaches Bearer token on authenticated calls and skips it on login', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse({
          accessToken: 'jwt-token-123',
          user: { id: 'u1', username: 'alice' },
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          user: { id: 'u1', username: 'alice' },
          teams: [],
        }),
      );

    const client = createApiClient({
      baseUrl: '/api/v2',
      getToken: () => 'stored-token-xyz',
      fetchImpl: fetchMock,
    });

    await client.auth.login({ username: 'alice', password: 'secret' });
    const [loginUrl, loginInit] = fetchMock.mock.calls[0];
    expect(loginUrl).toBe('/api/v2/auth/login');
    expect(loginInit?.method).toBe('POST');
    expect((loginInit?.headers as Record<string, string>).Authorization).toBeUndefined();

    await client.auth.getMe();
    const [meUrl, meInit] = fetchMock.mock.calls[1];
    expect(meUrl).toBe('/api/v2/auth/me');
    expect((meInit?.headers as Record<string, string>).Authorization).toBe(
      'Bearer stored-token-xyz',
    );
  });

  it('invokes onUnauthorized and throws ApiError with gRPC-Gateway details on 401', async () => {
    const onUnauthorized = vi.fn();
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      mockJsonResponse(
        {
          code: 16,
          message: 'token expired',
          details: [{ reason: 'EXPIRED' }],
        },
        401,
      ),
    );

    const client = createApiClient({
      baseUrl: '/api/v2',
      getToken: () => 'expired-token',
      onUnauthorized,
      fetchImpl: fetchMock,
    });

    await expect(client.auth.getMe()).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(401);
      expect(apiErr.code).toBe(16);
      expect(apiErr.message).toBe('token expired');
      expect(apiErr.isUnauthorized).toBe(true);
      return true;
    });

    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('serializes query arrays, booleans, and PageRequest params per OpenAPI v2 spec', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () =>
      mockJsonResponse({}),
    );

    const client = createApiClient({
      baseUrl: '/api/v2',
      getToken: () => 'tok',
      fetchImpl: fetchMock,
    });

    await client.vulnerabilities.search({
      query: 'FortiOS',
      severities: [Severity.SEVERITY_CRITICAL, Severity.SEVERITY_HIGH],
      regions: ['US', 'TW'],
      isKev: true,
      page: { page: 2, pageSize: 25 },
    });

    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/v2/vulnerabilities?query=FortiOS&severities=SEVERITY_CRITICAL&severities=SEVERITY_HIGH&isKev=true&regions=US&regions=TW&page.page=2&page.pageSize=25',
    );

    await client.advisories.list({ hasCve: false, region: 'TW' });
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v2/advisories?region=TW&hasCve=false');

    await client.vulnerabilities.getDossier('CVE-2026-1234', 'team-1');
    expect(fetchMock.mock.calls[2][0]).toBe(
      '/api/v2/vulnerabilities/CVE-2026-1234/dossier?teamId=team-1',
    );

    await client.vulnerabilities.updateTriageStatus({
      teamId: 'team-1',
      vulnerabilityId: 'CVE-2026-1234',
      status: TriageStatus.TRIAGE_STATUS_INVESTIGATING,
      noteMarkdown: 'Checking production firewalls',
    });
    expect(fetchMock.mock.calls[3][0]).toBe('/api/v2/triage');
    expect(fetchMock.mock.calls[3][1]?.method).toBe('PUT');

    await client.assets.import({
      teamId: 'team-1',
      format: 'cyclonedx_json',
      payloadText: '{"bomFormat":"CycloneDX"}',
    });
    expect(fetchMock.mock.calls[4][0]).toBe('/api/v2/teams/team-1/assets/import');

    await client.alerts.createChannel({
      teamId: 'team-1',
      name: 'SOC Slack',
      channelType: ChannelType.CHANNEL_TYPE_SLACK,
      config: { webhookUrl: 'https://hooks.slack.example/test' },
      enabled: true,
    });
    expect(fetchMock.mock.calls[5][0]).toBe('/api/v2/teams/team-1/notification-channels');
    expect(fetchMock.mock.calls[5][1]?.method).toBe('POST');

    await client.sources.trigger({ id: 'twcert', isBackfill: false });
    expect(fetchMock.mock.calls[6][0]).toBe('/api/v2/sources/twcert/trigger');
  });
});
