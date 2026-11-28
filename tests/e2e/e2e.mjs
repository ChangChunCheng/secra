import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { chromium } from 'playwright-core';

const BASE_URL = (process.env.SECRA_BASE_URL ?? 'http://localhost').replace(/\/+$/, '');
const API_BASE = `${BASE_URL}/api/v2`;
const MCP_URL = `${BASE_URL}/mcp`;
const WEBHOOK_SINK_URL = (process.env.WEBHOOK_SINK_URL ?? 'http://localhost:9999').replace(/\/+$/, '');
const WEBHOOK_TARGET_IN_DOCKER = process.env.WEBHOOK_TARGET_URL ?? 'http://webhook-sink:9999/hook';
const WEBHOOK_SECRET = 'secra-e2e-hmac-secret-2026';

let passedSteps = 0;

function logSection(title) {
  console.log(`\n============================================================`);
  console.log(`  ${title}`);
  console.log(`============================================================`);
}

function pass(msg) {
  passedSteps += 1;
  console.log(`  [PASS] ${msg}`);
}

async function httpRequest(url, options = {}) {
  const { method = 'GET', token, headers = {}, body } = options;
  const reqHeaders = { Accept: 'application/json', ...headers };
  if (token) {
    reqHeaders.Authorization = `Bearer ${token}`;
  }
  let rawBody;
  if (body !== undefined) {
    reqHeaders['Content-Type'] = reqHeaders['Content-Type'] ?? 'application/json';
    rawBody = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const resp = await fetch(url, { method, headers: reqHeaders, body: rawBody });
  const text = await resp.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: resp.status, ok: resp.ok, headers: resp.headers, text, json };
}

async function apiRequest(path, options = {}) {
  const res = await httpRequest(`${API_BASE}${path}`, options);
  if (!res.ok) {
    throw new Error(`API ${options.method ?? 'GET'} ${path} failed with HTTP ${res.status}: ${res.text}`);
  }
  return res.json;
}

function computeHmacSignature(secret, rawBody) {
  const digest = crypto.createHmac('sha256', secret).update(rawBody, 'utf8').digest('hex');
  return `sha256=${digest}`;
}

async function waitForCondition(fn, { timeoutMs = 15000, intervalMs = 400, description = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${description}${lastErr ? `: ${lastErr.message}` : ''}`);
}

// ---------------------------------------------------------------------------
// MCP Streamable HTTP Helper
// ---------------------------------------------------------------------------
class McpClient {
  constructor(url, token) {
    this.url = url;
    this.token = token;
    this.sessionId = null;
    this.nextId = 1;
  }

  async rpc(method, params, { isNotification = false } = {}) {
    const payload = { jsonrpc: '2.0', method };
    if (!isNotification) {
      payload.id = this.nextId++;
    }
    if (params !== undefined) {
      payload.params = params;
    }

    const headers = {
      Accept: 'application/json, text/event-stream',
      'Content-Type': 'application/json',
    };
    if (this.sessionId) {
      headers['Mcp-Session-Id'] = this.sessionId;
    }

    const res = await httpRequest(this.url, {
      method: 'POST',
      token: this.token,
      headers,
      body: payload,
    });

    const sid = res.headers.get('mcp-session-id');
    if (sid) {
      this.sessionId = sid;
    }

    if (isNotification) {
      assert.ok(
        res.status === 202 || res.status === 204,
        `Expected 202/204 for MCP notification ${method}, got HTTP ${res.status}: ${res.text}`,
      );
      return null;
    }

    assert.equal(res.status, 200, `MCP ${method} failed HTTP ${res.status}: ${res.text}`);
    assert.ok(res.json, `MCP ${method} did not return JSON: ${res.text}`);
    return res.json;
  }

  async initialize() {
    const res = await this.rpc('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'secra-e2e-client', version: '2.0.0' },
    });
    assert.ok(res.result, `MCP initialize error: ${JSON.stringify(res)}`);
    assert.ok(this.sessionId, 'MCP initialize must return Mcp-Session-Id header');
    await this.rpc('notifications/initialized', {}, { isNotification: true });
    return res.result;
  }

  async listTools() {
    const res = await this.rpc('tools/list', {});
    assert.ok(res.result?.tools, `MCP tools/list error: ${JSON.stringify(res)}`);
    return res.result.tools;
  }

  async callTool(name, args = {}) {
    const res = await this.rpc('tools/call', { name, arguments: args });
    assert.ok(res.result, `MCP tools/call ${name} JSON-RPC error: ${JSON.stringify(res)}`);
    const textContent = res.result.content?.[0]?.text ?? '';
    let parsed = null;
    try {
      parsed = textContent ? JSON.parse(textContent) : null;
    } catch {
      parsed = textContent;
    }
    return {
      isError: Boolean(res.result.isError),
      raw: res.result,
      data: parsed,
    };
  }
}

// ---------------------------------------------------------------------------
// PHASE 1: Fresh Stack Health & Default Admin Bootstrap
// ---------------------------------------------------------------------------
async function phase1HealthAndAuth() {
  logSection('Phase 1: Fresh Stack Health & Bootstrap Auth');

  const healthz = await httpRequest(`${BASE_URL}/healthz`);
  assert.equal(healthz.status, 200, `/healthz returned ${healthz.status}`);
  assert.equal(healthz.json?.status, 'ok');
  pass('/healthz returned status=ok');

  const readyz = await httpRequest(`${BASE_URL}/readyz`);
  assert.equal(readyz.status, 200, `/readyz returned ${readyz.status}`);
  assert.equal(readyz.json?.status, 'ready');
  assert.equal(readyz.json?.database, 'ok');
  pass('/readyz returned status=ready, database=ok');

  const rootHtml = await httpRequest(`${BASE_URL}/`, { headers: { Accept: 'text/html' } });
  assert.equal(rootHtml.status, 200, `GET / returned ${rootHtml.status}`);
  assert.ok(rootHtml.text.includes('<!DOCTYPE html>') || rootHtml.text.includes('<html'), 'GET / did not serve HTML');
  pass('GET / served Next.js static HTML via Nginx');

  const loginRes = await apiRequest('/auth/login', {
    method: 'POST',
    body: { username: 'admin', password: 'admin' },
  });
  assert.ok(loginRes.accessToken, 'login must return accessToken');
  assert.equal(loginRes.user?.username, 'admin');
  assert.equal(loginRes.user?.orgRole, 'ORG_ROLE_ADMIN');
  pass('POST /api/v2/auth/login succeeded for default admin/admin');

  const meRes = await apiRequest('/auth/me', { token: loginRes.accessToken });
  assert.equal(meRes.user?.username, 'admin');
  const defaultTeam = (meRes.teams ?? []).find((t) => t.teamSlug === 'default') ?? meRes.teams?.[0];
  assert.ok(defaultTeam?.teamId, `Expected bootstrapped default team, got: ${JSON.stringify(meRes.teams)}`);
  pass(`GET /api/v2/auth/me returned default team (${defaultTeam.teamSlug} / ${defaultTeam.teamId})`);

  return { adminToken: loginRes.accessToken, defaultTeam };
}

// ---------------------------------------------------------------------------
// PHASE 2: Multi-Region/Vendor + Pre-CVE Advisory Ingestion
// ---------------------------------------------------------------------------
async function phase2MultiRegionIngestion(adminToken, defaultTeam) {
  logSection('Phase 2: Multi-Region/Vendor + Pre-CVE Ingestion');

  // 2a. TW TWCERT (zh-TW) linked to CVE-2026-4242
  const advTW = await apiRequest('/advisories', {
    method: 'POST',
    token: adminToken,
    body: {
      externalId: 'TVN-202604-0042',
      title: 'FortiOS 遠端程式碼執行零時差漏洞',
      summary: '台灣電腦網路危機處理暨協調中心 (TWCERT/CC) 通報 FortiOS 存在嚴重遠端程式碼執行漏洞，建議儘速更新至 7.2.7 以上版本。',
      contentMarkdown: '### TWCERT/CC 台灣資安通報\n受影響產品：FortiOS < 7.2.7。\n請立即套用官方修補程式。',
      sourceUrl: 'https://www.twcert.org.tw/tw/cp-132-2026-4242.html',
      region: 'TW',
      cveIds: ['CVE-2026-4242'],
      severity: 'SEVERITY_CRITICAL',
      cvssScore: 9.8,
      remediation: '更新至 FortiOS 7.2.7 以上版本。',
      tags: ['twcert', 'zh-TW'],
    },
  });
  assert.equal(advTW.advisory?.reviewStatus, 'REVIEW_STATUS_PUBLISHED');
  pass(`Ingested TW TWCERT (zh-TW) advisory linked to CVE-2026-4242 (${advTW.advisory.id})`);

  // 2b. JP JVN (ja) linked to CVE-2026-4242
  const advJP = await apiRequest('/advisories', {
    method: 'POST',
    token: adminToken,
    body: {
      externalId: 'JVNDB-2026-004242',
      title: 'FortiOS におけるリモートコード実行の脆弱性',
      summary: 'Fortinet が提供する FortiOS には、認証不要でリモートコード実行が可能な脆弱性が存在します。',
      contentMarkdown: '### JVNDB 脆弱性対策情報\n影響を受けるシステム：FortiOS 7.2.7 未満。\n対策：最新版へアップデートしてください。',
      sourceUrl: 'https://jvndb.jvn.jp/ja/contents/2026/JVNDB-2026-004242.html',
      region: 'JP',
      cveIds: ['CVE-2026-4242'],
      severity: 'SEVERITY_CRITICAL',
      cvssScore: 9.8,
      remediation: 'FortiOS 7.2.7 以降へアップデートしてください。',
      tags: ['jvn', 'ja'],
    },
  });
  assert.equal(advJP.advisory?.reviewStatus, 'REVIEW_STATUS_PUBLISHED');
  pass(`Ingested JP JVN (ja) advisory linked to CVE-2026-4242 (${advJP.advisory.id})`);

  // 2c. US / Fortinet critical advisory for CVE-2026-4242 (latest manual score = 9.8 wins canonical tie-break)
  const advUS = await apiRequest('/advisories', {
    method: 'POST',
    token: adminToken,
    body: {
      externalId: 'FG-IR-26-4242',
      title: 'Fortinet FortiOS Critical Pre-Auth Remote Code Execution (CVE-2026-4242)',
      summary: 'A heap-based buffer overflow in FortiOS SSL-VPN daemon allows unauthenticated remote code execution.',
      contentMarkdown: '## Summary\nFortiOS versions prior to **7.2.7** are vulnerable to remote code execution.\n\n## Remediation\nUpgrade FortiOS to **7.2.7** or later immediately.',
      sourceUrl: 'https://www.fortiguard.com/psirt/FG-IR-26-4242',
      region: 'US',
      cveIds: ['CVE-2026-4242'],
      severity: 'SEVERITY_CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      remediation: 'Upgrade FortiOS to 7.2.7 or higher.',
      tags: ['fortinet', 'rce', 'ssl-vpn'],
      affectedPackages: [
        {
          vendorNorm: 'fortinet',
          productNorm: 'fortios',
          cpe: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*',
          ecosystem: 'firmware',
          versionScheme: 'VERSION_SCHEME_VENDOR',
          versionStart: '7.0.0',
          versionStartInclusive: true,
          versionEnd: '7.2.7',
          versionEndInclusive: false,
          fixedVersion: '7.2.7',
        },
      ],
      references: [
        {
          url: 'https://www.fortiguard.com/psirt/FG-IR-26-4242',
          source: 'fortinet',
          tags: ['vendor-advisory'],
        },
      ],
    },
  });
  assert.equal(advUS.advisory?.reviewStatus, 'REVIEW_STATUS_PUBLISHED');
  pass(`Ingested US/Fortinet advisory for CVE-2026-4242 (${advUS.advisory.id})`);

  // 2d. Pre-CVE Advisory (0 CVE IDs, region TW)
  const advPreCVE = await apiRequest('/advisories', {
    method: 'POST',
    token: adminToken,
    body: {
      externalId: 'TVN-202604-PRECVE-01',
      title: 'TWCERT 零時差邊界閘道異常入侵預警 (Pre-CVE)',
      summary: '偵測到尚未指派 CVE 編號之邊界閘道零時差攻擊手法，請管理員先行封鎖管理介面外部存取。',
      contentMarkdown: '### 早期預警 (尚未取得 CVE 編號)\n目前原廠尚未發布正式 CVE ID，請先啟用 WAF 規則並限制外部存取。',
      sourceUrl: 'https://www.twcert.org.tw/tw/cp-132-precve-01.html',
      region: 'TW',
      cveIds: [],
      severity: 'SEVERITY_HIGH',
      remediation: '限制管理介面僅允許內部跳板機存取。',
      tags: ['pre-cve', 'zero-day', 'twcert'],
    },
  });
  assert.equal(advPreCVE.advisory?.reviewStatus, 'REVIEW_STATUS_PUBLISHED');
  assert.equal((advPreCVE.advisory?.cveIds ?? []).length, 0);
  pass(`Ingested Pre-CVE advisory (0 CVE IDs, region TW): ${advPreCVE.advisory.id}`);

  // Verify Canonical Score & Dossier aggregation
  const dossierRes = await apiRequest(`/vulnerabilities/CVE-2026-4242/dossier?teamId=${defaultTeam.teamId}`, {
    token: adminToken,
  });
  const dossier = dossierRes.dossier;
  assert.equal(dossier?.vulnerability?.cveId, 'CVE-2026-4242');
  assert.equal(dossier?.vulnerability?.canonicalSeverity, 'SEVERITY_CRITICAL');
  assert.equal(dossier?.vulnerability?.canonicalCvssScore, 9.8);
  assert.ok((dossier?.advisories ?? []).length >= 3, `Expected >=3 linked advisories, got ${dossier?.advisories?.length}`);
  const regions = new Set((dossier?.advisories ?? []).map((a) => a.region));
  assert.ok(regions.has('US') && regions.has('TW') && regions.has('JP'), `Expected US/TW/JP regions in dossier, got ${[...regions]}`);
  pass(`CVE-2026-4242 Dossier verified: Canonical CVSS 9.8 CRITICAL across regions [${[...regions].join(', ')}]`);

  // Verify multilingual search (en / zh-TW / ja)
  for (const [lang, q] of [
    ['en', 'FortiOS'],
    ['zh-TW', '遠端程式碼執行'],
    ['ja', 'リモートコード実行'],
  ]) {
    const searchRes = await apiRequest(`/vulnerabilities?query=${encodeURIComponent(q)}`, {
      token: adminToken,
    });
    const found = (searchRes.vulnerabilities ?? []).some((v) => v.cveId === 'CVE-2026-4242');
    assert.ok(found, `Multilingual search (${lang}: "${q}") did not return CVE-2026-4242: ${JSON.stringify(searchRes)}`);
    pass(`Multilingual search (${lang}: "${q}") matched CVE-2026-4242`);
  }

  // Verify Pre-CVE hasCve=false listing
  const preCveList = await apiRequest('/advisories?hasCve=false', { token: adminToken });
  const preCveFound = (preCveList.advisories ?? []).some((a) => a.externalId === 'TVN-202604-PRECVE-01');
  assert.ok(preCveFound, `GET /api/v2/advisories?hasCve=false did not return Pre-CVE advisory: ${JSON.stringify(preCveList)}`);
  const hasAnyCve = (preCveList.advisories ?? []).some((a) => (a.cveIds ?? []).length > 0);
  assert.equal(hasAnyCve, false, 'hasCve=false must only return advisories with 0 CVE IDs');
  pass('GET /api/v2/advisories?hasCve=false returned Pre-CVE advisory exclusively');

  return { preCveAdvisoryId: advPreCVE.advisory.id };
}

// ---------------------------------------------------------------------------
// PHASE 3: Team CycloneDX 1.5 SBOM Import & Exposure Matching
// ---------------------------------------------------------------------------
async function phase3SbomImportAndExposure(adminToken) {
  logSection('Phase 3: CycloneDX 1.5 SBOM Import & Exposure Matching');

  const cycloneDxSbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    components: [
      {
        type: 'firmware',
        group: 'fortinet',
        name: 'fortios',
        version: '7.2.6',
        cpe: 'cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*',
        description: 'Edge Firewall Primary (Vulnerable)',
      },
      {
        type: 'firmware',
        group: 'fortinet',
        name: 'fortios',
        version: '7.2.8',
        cpe: 'cpe:2.3:o:fortinet:fortios:7.2.8:*:*:*:*:*:*:*',
        description: 'Edge Firewall Patched (Safe)',
      },
    ],
  };

  const importRes = await apiRequest('/teams/default/assets/import', {
    method: 'POST',
    token: adminToken,
    body: {
      format: 'cyclonedx_json',
      payloadText: JSON.stringify(cycloneDxSbom),
      replaceExisting: true,
    },
  });
  assert.equal(importRes.importedCount, 2, `Expected 2 imported SBOM assets, got ${JSON.stringify(importRes)}`);
  assert.ok((importRes.exposuresDetected ?? 0) >= 1, `Expected >=1 exposure detected, got ${JSON.stringify(importRes)}`);
  pass(`Imported CycloneDX 1.5 SBOM (imported=${importRes.importedCount}, exposuresDetected=${importRes.exposuresDetected})`);

  const exposuresRes = await apiRequest('/teams/default/exposures', { token: adminToken });
  const exposures = exposuresRes.exposures ?? [];
  const vulnMatch = exposures.find(
    (e) => e.cveId === 'CVE-2026-4242' && e.assetVersion === '7.2.6',
  );
  assert.ok(vulnMatch, `Expected exposure for fortios 7.2.6 & CVE-2026-4242, got: ${JSON.stringify(exposures)}`);
  assert.equal(
    vulnMatch.matchConfidence,
    'MATCH_CONFIDENCE_CONFIRMED_AFFECTED',
    `Expected CONFIRMED_AFFECTED, got ${vulnMatch.matchConfidence}`,
  );
  pass('FortiOS 7.2.6 produced confirmed_affected exposure for CVE-2026-4242');

  const falsePositive = exposures.find((e) => e.assetVersion === '7.2.8');
  assert.equal(
    falsePositive,
    undefined,
    `Patched FortiOS 7.2.8 produced false-positive exposure: ${JSON.stringify(falsePositive)}`,
  );
  pass('Patched FortiOS 7.2.8 produced ZERO exposures (zero false positives)');
}

// ---------------------------------------------------------------------------
// PHASE 4: HMAC-Signed Webhook Alert Delivery
// ---------------------------------------------------------------------------
async function phase4HmacWebhookAlerting(adminToken) {
  logSection('Phase 4: HMAC-Signed Webhook Alert Delivery');

  // Clear webhook-sink deliveries
  const clearRes = await httpRequest(`${WEBHOOK_SINK_URL}/deliveries`, { method: 'DELETE' });
  assert.equal(clearRes.status, 200);

  // Create Generic Webhook channel pointing to webhook-sink:9999/hook
  const chRes = await apiRequest('/teams/default/notification-channels', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'E2E SOC Webhook Sink',
      channelType: 'CHANNEL_TYPE_WEBHOOK',
      config: {
        url: WEBHOOK_TARGET_IN_DOCKER,
        secret: WEBHOOK_SECRET,
      },
      enabled: true,
    },
  });
  const channelId = chRes.channel?.id;
  assert.ok(channelId, `Failed to create webhook channel: ${JSON.stringify(chRes)}`);
  pass(`Created Generic Webhook Notification Channel (${channelId})`);

  // Create Alert Rule matching confirmed_affected CRITICAL team exposures immediately
  const ruleRes = await apiRequest('/teams/default/alert-rules', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'E2E Critical Team Exposure Rule',
      conditions: {
        matchTeamAssets: true,
        minMatchConfidence: 'MATCH_CONFIDENCE_CONFIRMED_AFFECTED',
        minSeverity: 'SEVERITY_CRITICAL',
        kevOnly: false,
        includePreCve: false,
      },
      channelIds: [channelId],
      deliveryMode: 'DELIVERY_MODE_IMMEDIATE',
      timezone: 'Asia/Taipei',
      enabled: true,
    },
  });
  const ruleId = ruleRes.rule?.id;
  assert.ok(ruleId, `Failed to create alert rule: ${JSON.stringify(ruleRes)}`);
  pass(`Created Immediate Alert Rule (${ruleId})`);

  // 4a. Trigger TestNotificationChannel
  const testRes = await apiRequest(`/teams/default/notification-channels/${channelId}/test`, {
    method: 'POST',
    token: adminToken,
    body: { message: 'SECRA v2 E2E HMAC Webhook Test' },
  });
  assert.equal(testRes.success, true, `TestNotificationChannel failed: ${JSON.stringify(testRes)}`);
  pass(`TestNotificationChannel succeeded (latency=${testRes.latencyMs}ms)`);

  // 4b. Ingest a NEW critical advisory matching FortiOS 7.2.6 to trigger live exposure -> alert delivery
  const liveAlertCve = `CVE-2026-${4300 + (Math.floor(Date.now() / 1000) % 5000)}`;
  const liveAlertExternalId = `FG-IR-26-${liveAlertCve}`;
  await apiRequest('/advisories', {
    method: 'POST',
    token: adminToken,
    body: {
      externalId: liveAlertExternalId,
      title: `Fortinet FortiOS Critical Auth Bypass in Admin Portal (${liveAlertCve})`,
      summary: 'Critical authentication bypass affecting FortiOS < 7.2.7 allowing full administrative takeover.',
      contentMarkdown: 'Immediate patch to FortiOS 7.2.7 required.',
      sourceUrl: `https://www.fortiguard.com/psirt/${liveAlertExternalId}`,
      region: 'US',
      cveIds: [liveAlertCve],
      severity: 'SEVERITY_CRITICAL',
      cvssScore: 9.9,
      remediation: 'Upgrade FortiOS to 7.2.7 or later.',
      affectedPackages: [
        {
          vendorNorm: 'fortinet',
          productNorm: 'fortios',
          versionScheme: 'VERSION_SCHEME_VENDOR',
          versionStart: '7.0.0',
          versionStartInclusive: true,
          versionEnd: '7.2.7',
          versionEndInclusive: false,
          fixedVersion: '7.2.7',
        },
      ],
    },
  });
  pass(`Ingested newly matching critical advisory ${liveAlertCve} to trigger live alert dispatch`);

  // Wait for webhook-sink to receive BOTH test and live alert deliveries
  const captured = await waitForCondition(
    async () => {
      const res = await httpRequest(`${WEBHOOK_SINK_URL}/deliveries`);
      const items = res.json?.deliveries ?? [];
      const hasTest = items.some((d) => d.parsedBody?.is_test === true);
      const hasLive = items.some((d) => d.parsedBody?.is_test === false);
      return hasTest && hasLive ? items : null;
    },
    { timeoutMs: 15000, description: 'test + live webhook deliveries at webhook-sink' },
  );

  for (const delivery of captured) {
    const sigHeader = delivery.headers['x-secra-signature'];
    assert.ok(sigHeader, `Missing X-SECRA-Signature header on delivery ${delivery.id}`);
    const expectedSig = computeHmacSignature(WEBHOOK_SECRET, delivery.rawBody);
    assert.equal(
      sigHeader,
      expectedSig,
      `HMAC signature mismatch on delivery ${delivery.id}: got ${sigHeader}, expected ${expectedSig}`,
    );
  }
  const liveDelivery = captured.find((d) => d.parsedBody?.is_test === false);
  const liveHasCve = JSON.stringify(liveDelivery.parsedBody).includes(liveAlertCve);
  assert.ok(liveHasCve, `Live webhook payload did not mention ${liveAlertCve}: ${liveDelivery.rawBody}`);
  pass(`Verified ${captured.length} webhook deliveries (test + live ${liveAlertCve}) with valid X-SECRA-Signature HMAC-SHA256`);

  // Verify alert-deliveries API records status="sent"
  const deliveryHistory = await apiRequest('/teams/default/alert-deliveries', { token: adminToken });
  const sentRecord = (deliveryHistory.deliveries ?? []).find(
    (d) => d.alertRuleId === ruleId && d.channelId === channelId && d.status === 'sent',
  );
  assert.ok(
    sentRecord,
    `Expected status=sent in /api/v2/teams/default/alert-deliveries, got: ${JSON.stringify(deliveryHistory)}`,
  );
  pass(`GET /api/v2/teams/default/alert-deliveries recorded status="sent" (delivery=${sentRecord.id})`);
}

// ---------------------------------------------------------------------------
// PHASE 5: Native MCP Client (/mcp Streamable HTTP through Nginx)
// ---------------------------------------------------------------------------
async function phase5NativeMcp(adminToken, defaultTeam) {
  logSection('Phase 5: Native MCP Server (/mcp Streamable HTTP via Nginx)');

  // Create read-only Scoped API Token (intel:read only)
  const roTokenRes = await apiRequest('/tokens', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'E2E Read-Only Agent',
      teamId: defaultTeam.teamId,
      scopes: ['intel:read'],
    },
  });
  const roToken = roTokenRes.token;
  assert.ok(roToken?.startsWith('secra_'), 'Read-only token must start with secra_');

  // Create trusted Scoped API Token
  const trustedTokenRes = await apiRequest('/tokens', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'E2E Trusted SOC Agent',
      teamId: defaultTeam.teamId,
      scopes: ['intel:read', 'assets:read', 'ingest:publish', 'triage:write'],
    },
  });
  const trustedToken = trustedTokenRes.token;
  assert.ok(trustedToken?.startsWith('secra_'), 'Trusted token must start with secra_');
  pass('Issued read-only (intel:read) and trusted (intel:read, assets:read, ingest:publish, triage:write) Scoped API Tokens');

  // Connect read-only MCP client
  const roClient = new McpClient(MCP_URL, roToken);
  const initInfo = await roClient.initialize();
  assert.ok(initInfo.serverInfo?.name, 'MCP initialize must include serverInfo.name');
  pass(`MCP initialize succeeded (${initInfo.serverInfo.name} v${initInfo.serverInfo.version}, session=${roClient.sessionId})`);

  // Verify tools/list returns all 6 core tools
  const tools = await roClient.listTools();
  const toolNames = tools.map((t) => t.name).sort();
  const expectedTools = [
    'check_exposure',
    'get_cve_dossier',
    'list_advisories',
    'search_vulnerabilities',
    'submit_advisory',
    'update_triage_status',
  ];
  assert.deepEqual(toolNames, expectedTools, `Unexpected MCP tool list: ${JSON.stringify(toolNames)}`);
  pass(`MCP tools/list returned all 6 core tools: ${toolNames.join(', ')}`);

  // search_vulnerabilities (multilingual query)
  const mcpSearch = await roClient.callTool('search_vulnerabilities', { query: '遠端程式碼執行' });
  assert.equal(mcpSearch.isError, false, `search_vulnerabilities error: ${JSON.stringify(mcpSearch.data)}`);
  assert.ok(
    (mcpSearch.data?.vulnerabilities ?? []).some((v) => v.cve_id === 'CVE-2026-4242'),
    `MCP search_vulnerabilities did not find CVE-2026-4242: ${JSON.stringify(mcpSearch.data)}`,
  );
  pass('MCP search_vulnerabilities (zh-TW query) found CVE-2026-4242');

  // get_cve_dossier
  const mcpDossier = await roClient.callTool('get_cve_dossier', {
    cve_id: 'CVE-2026-4242',
    team_id: 'default',
  });
  assert.equal(mcpDossier.isError, false, `get_cve_dossier error: ${JSON.stringify(mcpDossier.data)}`);
  assert.equal(mcpDossier.data?.vulnerability?.cve_id, 'CVE-2026-4242');
  assert.ok((mcpDossier.data?.advisories ?? []).length >= 3, 'Expected >=3 advisories in MCP dossier timeline');
  assert.ok((mcpDossier.data?.score_matrix ?? []).length >= 1, 'Expected score_matrix in MCP dossier');
  pass('MCP get_cve_dossier returned cross-source timeline & score matrix for CVE-2026-4242');

  // list_advisories (has_cve: false)
  const mcpPreCve = await roClient.callTool('list_advisories', { has_cve: false });
  assert.equal(mcpPreCve.isError, false, `list_advisories error: ${JSON.stringify(mcpPreCve.data)}`);
  assert.ok(
    (mcpPreCve.data?.advisories ?? []).some((a) => a.external_id === 'TVN-202604-PRECVE-01'),
    `MCP list_advisories(has_cve=false) missed Pre-CVE advisory: ${JSON.stringify(mcpPreCve.data)}`,
  );
  pass('MCP list_advisories(has_cve=false) returned Pre-CVE advisory');

  // check_exposure (ad-hoc with read-only intel:read token)
  const mcpAdHocExp = await roClient.callTool('check_exposure', {
    vendor: 'fortinet',
    product: 'fortios',
    version: '7.2.6',
  });
  assert.equal(mcpAdHocExp.isError, false, `check_exposure ad-hoc error: ${JSON.stringify(mcpAdHocExp.data)}`);
  assert.ok((mcpAdHocExp.data?.confirmed_count ?? 0) >= 1, `Expected confirmed_count>=1: ${JSON.stringify(mcpAdHocExp.data)}`);
  pass(`MCP check_exposure (ad-hoc fortinet/fortios/7.2.6) detected confirmed_count=${mcpAdHocExp.data.confirmed_count}`);

  // Scope enforcement: read-only token MUST be rejected for submit_advisory & update_triage_status
  const roSubmit = await roClient.callTool('submit_advisory', {
    title: 'Unauthorized Agent Submission',
    severity: 'LOW',
  });
  assert.equal(roSubmit.isError, true, 'Read-only token MUST be rejected for submit_advisory');
  assert.equal(roSubmit.data?.code, 'permission_denied', `Expected permission_denied, got ${JSON.stringify(roSubmit.data)}`);

  const roTriage = await roClient.callTool('update_triage_status', {
    team_id: 'default',
    cve_id: 'CVE-2026-4242',
    status: 'investigating',
  });
  assert.equal(roTriage.isError, true, 'Read-only token MUST be rejected for update_triage_status');
  assert.equal(roTriage.data?.code, 'permission_denied', `Expected permission_denied, got ${JSON.stringify(roTriage.data)}`);
  pass('MCP scope enforcement rejected read-only token on submit_advisory & update_triage_status');

  // Connect trusted MCP client
  const trustedClient = new McpClient(MCP_URL, trustedToken);
  await trustedClient.initialize();

  // check_exposure (team inventory)
  const mcpTeamExp = await trustedClient.callTool('check_exposure', { team_id: 'default' });
  assert.equal(mcpTeamExp.isError, false, `check_exposure team error: ${JSON.stringify(mcpTeamExp.data)}`);
  assert.equal(mcpTeamExp.data?.mode, 'team_inventory');
  assert.ok((mcpTeamExp.data?.confirmed_count ?? 0) >= 1, `Expected team confirmed_count>=1: ${JSON.stringify(mcpTeamExp.data)}`);
  pass(`MCP check_exposure (team_inventory default) detected confirmed_count=${mcpTeamExp.data.confirmed_count}`);

  // submit_advisory with trusted token (ingest:publish -> published)
  const mcpSubmit = await trustedClient.callTool('submit_advisory', {
    external_id: 'AGENT-E2E-2026-001',
    title: 'SOC Agent Threat Intel: FortiOS Exploitation Telemetry',
    summary: 'Automated agent observed active scanning targeting CVE-2026-4242.',
    content_markdown: 'Observed active exploit attempts in honeypot sensors.',
    region: 'GLOBAL',
    cve_ids: ['CVE-2026-4242'],
    severity: 'CRITICAL',
    cvss_score: 9.8,
  });
  assert.equal(mcpSubmit.isError, false, `Trusted submit_advisory failed: ${JSON.stringify(mcpSubmit.data)}`);
  assert.equal(mcpSubmit.data?.advisory?.review_status, 'published');
  pass('MCP submit_advisory succeeded with trusted ingest:publish token (published immediately)');

  // update_triage_status with trusted token (triage:write)
  const mcpTriage = await trustedClient.callTool('update_triage_status', {
    team_id: 'default',
    cve_id: 'CVE-2026-4242',
    status: 'investigating',
    note_markdown: 'SOC Agent verified active exposure on FortiOS 7.2.6 edge firewall.',
  });
  assert.equal(mcpTriage.isError, false, `Trusted update_triage_status failed: ${JSON.stringify(mcpTriage.data)}`);
  assert.equal(mcpTriage.data?.triage_record?.status, 'investigating');
  pass('MCP update_triage_status succeeded with trusted triage:write token (status=investigating)');

  // Verify audit logs contain attributed mcp.tool.* records
  const auditRes = await apiRequest('/audit-logs?page.pageSize=50', { token: adminToken });
  const mcpAudits = (auditRes.auditLogs ?? []).filter((a) => a.action?.startsWith('mcp.tool.'));
  assert.ok(mcpAudits.length >= 6, `Expected >=6 mcp.tool.* audit logs, got ${mcpAudits.length}`);
  const actions = new Set(mcpAudits.map((a) => a.action));
  assert.ok(actions.has('mcp.tool.search_vulnerabilities'), 'Missing mcp.tool.search_vulnerabilities audit');
  assert.ok(actions.has('mcp.tool.submit_advisory'), 'Missing mcp.tool.submit_advisory audit');
  assert.ok(actions.has('mcp.tool.update_triage_status'), 'Missing mcp.tool.update_triage_status audit');
  pass(`GET /api/v2/audit-logs contains ${mcpAudits.length} attributed mcp.tool.* records`);
}

// ---------------------------------------------------------------------------
// PHASE 6: Playwright Real Chromium Browser E2E across zh-TW, en, ja
// ---------------------------------------------------------------------------
async function phase6PlaywrightBrowserE2E() {
  logSection('Phase 6: Playwright Real Chromium Browser E2E (zh-TW / en / ja)');

  const browser = await chromium.launch({ headless: true });
  const pageErrors = [];
  const server5xx = [];

  const attachWatchers = (page, label) => {
    page.on('pageerror', (err) => {
      pageErrors.push(`[${label}] pageerror: ${err.message}`);
    });
    page.on('response', (resp) => {
      if (resp.status() >= 500) {
        server5xx.push(`[${label}] HTTP ${resp.status()} ${resp.url()}`);
      }
    });
  };

  try {
    // 6a. Browser Locale Auto-Detection across zh-TW, ja-JP, en-US
    const localeChecks = [
      { browserLocale: 'zh-TW', expectedLang: 'zh-Hant-TW', expectedHeading: '登入 SECRA' },
      { browserLocale: 'ja-JP', expectedLang: 'ja', expectedHeading: 'SECRA にサインイン' },
      { browserLocale: 'en-US', expectedLang: 'en', expectedHeading: 'Sign in to SECRA' },
    ];

    for (const check of localeChecks) {
      const ctx = await browser.newContext({ locale: check.browserLocale });
      const page = await ctx.newPage();
      attachWatchers(page, `auto-locale:${check.browserLocale}`);

      await page.goto(`${BASE_URL}/login`, { waitUntil: 'networkidle' });
      await page.getByRole('heading', { name: check.expectedHeading }).waitFor({ timeout: 10000 });
      const htmlLang = await page.evaluate(() => document.documentElement.lang);
      assert.equal(
        htmlLang,
        check.expectedLang,
        `Browser locale ${check.browserLocale}: expected <html lang="${check.expectedLang}">, got "${htmlLang}"`,
      );
      pass(`Browser locale auto-detection (${check.browserLocale} -> ${check.expectedLang}): rendered "${check.expectedHeading}"`);
      await ctx.close();
    }

    // 6b. Authenticated Full-App Navigation across all 6 Views (in English context first)
    const context = await browser.newContext({
      locale: 'en-US',
      viewport: { width: 1440, height: 900 },
    });
    const page = await context.newPage();
    attachWatchers(page, 'authenticated-app');

    // Login via real /login form
    await page.goto(`${BASE_URL}/login`, { waitUntil: 'networkidle' });
    await page.locator('#login-username').fill('admin');
    await page.locator('#login-password').fill('admin');
    await page.locator('button[type="submit"]').click();

    // View 1: Intel Dashboard (/)
    await page.waitForURL(`${BASE_URL}/`, { timeout: 15000 });
    await page.getByRole('heading', { name: 'Intel Dashboard' }).waitFor({ timeout: 15000 });
    await page.waitForSelector('text=CVE-2026-4242', { timeout: 15000 });
    pass('View 1 (/) — Logged in via /login form & verified Intel Dashboard KPI + recent advisory stream');

    // View 2a: Vulnerability Explorer (/vulnerabilities) -> Click into CVE-2026-4242
    await page.goto(`${BASE_URL}/vulnerabilities`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=CVE-2026-4242', { timeout: 15000 });
    await page.getByRole('link', { name: /CVE-2026-4242/ }).first().click();

    // View 2b: CVE Dossier (/vulnerabilities/CVE-2026-4242)
    await page.waitForURL(/\/vulnerabilities\/CVE-2026-4242/, { timeout: 15000 });
    await page.waitForSelector('text=9.8', { timeout: 15000 });
    await page.waitForSelector('text=FortiOS 遠端程式碼執行零時差漏洞', { timeout: 15000 });
    await page.waitForSelector('text=FortiOS におけるリモートコード実行の脆弱性', { timeout: 15000 });

    // Submit a live Triage Note in the UI!
    const liveNoteText = 'Playwright E2E live triage note: patch window scheduled for tonight.';
    const noteTextarea = page.locator('textarea[aria-label="Triage Note"]');
    await noteTextarea.waitFor({ timeout: 10000 });
    await noteTextarea.fill(liveNoteText);
    await noteTextarea.locator('xpath=ancestor::form//button[@type="submit"]').click();
    await page.waitForSelector(`text=${liveNoteText}`, { timeout: 15000 });
    pass('View 2 (/vulnerabilities & /vulnerabilities/CVE-2026-4242) — Dossier score/timeline verified & live Triage Note submitted');

    // Also test direct hard reload on dynamic route /vulnerabilities/CVE-2026-4242 via Nginx rewrite
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector(`text=${liveNoteText}`, { timeout: 15000 });
    pass('Direct Nginx static fallback reload on /vulnerabilities/CVE-2026-4242 hydrated cleanly');

    // View 2c: Advisories Explorer (/advisories) -> Toggle Pre-CVE tab
    await page.goto(`${BASE_URL}/advisories`, { waitUntil: 'networkidle' });
    const preCveTab = page.getByRole('tab', { name: /Pre-CVE/i });
    await preCveTab.click();
    await page.waitForSelector('text=TWCERT 零時差邊界閘道異常入侵預警 (Pre-CVE)', { timeout: 15000 });
    pass('View 2c (/advisories) — Pre-CVE tab toggled & displayed Pre-CVE advisory');

    // View 3: Submit Advisory & Review Queue (/advisories/submit & /advisories/review)
    await page.goto(`${BASE_URL}/advisories/submit`, { waitUntil: 'networkidle' });
    await page.locator('form').first().waitFor({ timeout: 10000 });
    await page.goto(`${BASE_URL}/advisories/review`, { waitUntil: 'networkidle' });
    await page.locator('main h1').first().waitFor({ timeout: 10000 });
    pass('View 3 (/advisories/submit & /advisories/review) — Both pages rendered cleanly');

    // View 4: Team Assets & Exposure (/teams/default/assets)
    await page.goto(`${BASE_URL}/teams/default/assets`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=fortios', { timeout: 15000 });
    const exposuresTab = page.getByRole('tab', { name: /Exposure/i });
    await exposuresTab.click();
    await page.waitForSelector('text=CVE-2026-4242', { timeout: 15000 });
    await page.waitForSelector('text=Confirmed Affected', { timeout: 15000 });
    pass('View 4 (/teams/default/assets) — Verified SBOM assets & Confirmed Affected exposure for CVE-2026-4242');

    // View 5: Team Alert Rules & Channels (/teams/default/alerts)
    await page.goto(`${BASE_URL}/teams/default/alerts`, { waitUntil: 'networkidle' });
    await page.getByText('E2E SOC Webhook Sink').first().waitFor({ timeout: 15000 });
    await page.getByRole('tab', { name: /Rules/i }).click();
    await page.getByText('E2E Critical Team Exposure Rule').first().waitFor({ timeout: 15000 });
    await page.getByRole('tab', { name: /Deliver/i }).click();
    await page.locator('tbody').getByText('E2E SOC Webhook Sink').first().waitFor({ timeout: 15000 });
    pass('View 5 (/teams/default/alerts) — Verified Webhook channel, Alert Rule & delivery log');

    // View 6: Admin & Agent Integrations (/admin)
    await page.goto(`${BASE_URL}/admin`, { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: /Admin/i }).waitFor({ timeout: 10000 });
    // Collectors tab (default)
    await page.getByText('nvd').first().waitFor({ timeout: 15000 });
    // Users & Teams tab
    await page.getByRole('tab', { name: /Users/i }).click();
    await page.locator('tbody').getByText('admin').first().waitFor({ timeout: 15000 });
    // Scoped API Tokens & MCP tab
    await page.getByRole('tab', { name: /MCP|Token/i }).click();
    await page.getByText('E2E Trusted SOC Agent').first().waitFor({ timeout: 15000 });
    await page.getByText('/mcp').first().waitFor({ timeout: 15000 });
    // Audit Logs tab
    await page.getByRole('tab', { name: /Audit/i }).click();
    await page.locator('tbody').getByText(/mcp\.tool\./).first().waitFor({ timeout: 15000 });
    pass('View 6 (/admin) — Verified Collectors, Users/Teams, Scoped API Tokens + MCP config, and Audit Logs');

    // 6c. Manual Language Switcher (zh-TW -> ja -> en) in live authenticated UI
    const switcher = page.locator('#secra-locale-select');
    await switcher.selectOption('zh-TW');
    await page.getByRole('heading', { name: '系統管理與 AI 代理整合' }).waitFor({ timeout: 10000 });
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'zh-Hant-TW');

    await switcher.selectOption('ja');
    await page.getByRole('heading', { name: '管理・エージェント連携' }).waitFor({ timeout: 10000 });
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'ja');

    await switcher.selectOption('en');
    await page.getByRole('heading', { name: 'Admin & Agent Integrations' }).waitFor({ timeout: 10000 });
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'en');
    pass('Manual language switcher live-switched zh-TW -> ja -> en with zero reload errors');

    await context.close();
  } finally {
    await browser.close();
  }

  assert.equal(
    pageErrors.length,
    0,
    `Detected ${pageErrors.length} uncaught browser page errors:\n${pageErrors.join('\n')}`,
  );
  assert.equal(
    server5xx.length,
    0,
    `Detected ${server5xx.length} HTTP 5xx responses:\n${server5xx.join('\n')}`,
  );
  pass('ZERO uncaught page errors and ZERO HTTP 5xx API responses across all Playwright checks');
}

// ---------------------------------------------------------------------------
// Main Runner
// ---------------------------------------------------------------------------
async function main() {
  const startedAt = Date.now();
  console.log(`SECRA v2 Full-Stack E2E Suite`);
  console.log(`  Base URL:     ${BASE_URL}`);
  console.log(`  Webhook Sink: ${WEBHOOK_SINK_URL}`);

  const { adminToken, defaultTeam } = await phase1HealthAndAuth();
  await phase2MultiRegionIngestion(adminToken, defaultTeam);
  await phase3SbomImportAndExposure(adminToken);
  await phase4HmacWebhookAlerting(adminToken);
  await phase5NativeMcp(adminToken, defaultTeam);
  await phase6PlaywrightBrowserE2E();

  const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
  console.log(`\n============================================================`);
  console.log(`  ALL ${passedSteps} E2E ASSERTIONS PASSED in ${elapsedSec}s`);
  console.log(`============================================================\n`);
}

main().catch((err) => {
  console.error('\n[E2E FAILED]', err);
  process.exit(1);
});
