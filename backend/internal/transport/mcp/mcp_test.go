package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
	"github.com/ChangChunCheng/secra/internal/storage"
	mcptransport "github.com/ChangChunCheng/secra/internal/transport/mcp"
)

type mcpTestEnv struct {
	db            *bun.DB
	repos         *storage.Repositories
	eventBus      *domain.InMemoryEventBus
	jwtMgr        *auth.JWTManager
	tokenMgr      *auth.TokenManager
	authenticator *auth.Authenticator
	auditLogger   *auth.AuditLogger
	pipeline      *ingest.Pipeline
	matcher       *matching.Engine
	vulnSvc       *service.VulnerabilityService
	advisorySvc   *service.AdvisoryService
	assetSvc      *service.AssetService
	mcpServer     *mcptransport.Server
	httpSrv       *httptest.Server

	adminUser   *domain.User
	defaultTeam *domain.Team
	otherTeam   *domain.Team

	nowTime time.Time
}

func setupMCPTestEnv(t *testing.T) (*mcpTestEnv, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_mcp_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start pgvector/pgvector:pg17 container")

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err, "get postgres DSN")

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err, "connect postgres")

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err, "apply v2 migrations")
	require.NoError(t, storage.SeedDefaultSources(ctx, wrapper.DB), "seed default sources")

	repos := storage.NewRepositories(wrapper.DB)
	bootRes, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "test-admin-pwd", "admin@secra.local")
	require.NoError(t, err)
	require.True(t, bootRes.Created)

	otherTeam := &domain.Team{
		Slug:        "platform-sec",
		Name:        "Platform Security",
		Description: "Secondary team for isolation tests",
	}
	require.NoError(t, repos.Teams.Create(ctx, otherTeam))

	env := &mcpTestEnv{
		db:          wrapper.DB,
		repos:       repos,
		adminUser:   bootRes.Admin,
		defaultTeam: bootRes.Team,
		otherTeam:   otherTeam,
		nowTime:     time.Now().UTC(),
	}

	jwtMgr, err := auth.NewJWTManager("test-jwt-secret-32-chars-minimum", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users).WithClock(func() time.Time {
		return env.nowTime
	})
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)
	auditLogger := auth.NewAuditLogger(repos.AuditLogs)

	eventBus := domain.NewInMemoryEventBus()
	searchProvider := search.NewPostgresSearchProvider(wrapper.DB)
	dossierSvc := service.NewDossierService(service.DossierServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
	})
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        eventBus,
	})
	matcher := matching.NewEngine(matching.EngineDeps{
		Assets:          repos.Assets,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})
	matcher.RegisterEventHandlers(eventBus)

	advisorySvc := service.NewAdvisoryService(pipeline, repos.Advisories, repos.AuditLogs)
	vulnSvc := service.NewVulnerabilityService(service.VulnerabilityServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		CollectorRuns:   repos.CollectorRuns,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
		AuditLogs:       repos.AuditLogs,
		Searcher:        searchProvider,
		DossierBuilder:  dossierSvc,
	})
	assetSvc := service.NewAssetService(service.AssetServiceDeps{
		Assets:    repos.Assets,
		Exposures: repos.Exposures,
		Teams:     repos.Teams,
		Triage:    repos.Triage,
		AuditLogs: repos.AuditLogs,
		Matcher:   matcher,
		EventBus:  eventBus,
	})

	mcpServer := mcptransport.NewServer(mcptransport.ServerDeps{
		Vulnerabilities: vulnSvc,
		Advisories:      advisorySvc,
		Assets:          assetSvc,
		Teams:           repos.Teams,
		Searcher:        searchProvider,
		Authenticator:   authenticator,
		Audit:           auditLogger,
		ServerVersion:   "2.0.0-test",
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpServer.HTTPHandler())
	httpSrv := httptest.NewServer(mux)

	env.eventBus = eventBus
	env.jwtMgr = jwtMgr
	env.tokenMgr = tokenMgr
	env.authenticator = authenticator
	env.auditLogger = auditLogger
	env.pipeline = pipeline
	env.matcher = matcher
	env.vulnSvc = vulnSvc
	env.advisorySvc = advisorySvc
	env.assetSvc = assetSvc
	env.mcpServer = mcpServer
	env.httpSrv = httpSrv

	cleanup := func() {
		httpSrv.Close()
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return env, cleanup
}

func (e *mcpTestEnv) mintToken(t *testing.T, name string, teamID *uuid.UUID, scopes []string, expiresAt *time.Time) (string, *domain.APIToken) {
	t.Helper()
	raw, rec, err := e.tokenMgr.CreateToken(context.Background(), e.adminUser.ID, teamID, name, scopes, expiresAt)
	require.NoError(t, err)
	return raw, rec
}

func (e *mcpTestEnv) postMCP(t *testing.T, token, sessionID string, payload any) (*http.Response, []byte) {
	t.Helper()
	var bodyBytes []byte
	switch v := payload.(type) {
	case string:
		bodyBytes = []byte(v)
	case []byte:
		bodyBytes = v
	default:
		var err error
		bodyBytes, err = json.Marshal(v)
		require.NoError(t, err)
	}

	req, err := http.NewRequest(http.MethodPost, e.httpSrv.URL+"/mcp", bytes.NewReader(bodyBytes))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if sessionID != "" {
		req.Header.Set(mcptransport.HeaderSessionID, sessionID)
	}

	resp, err := e.httpSrv.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, respBody
}

func decodeToolCallOutput(t *testing.T, respBody []byte) (mcptransport.CallToolResult, map[string]any) {
	t.Helper()
	var rpcResp struct {
		JSONRPC string                     `json:"jsonrpc"`
		ID      json.RawMessage            `json:"id"`
		Result  mcptransport.CallToolResult `json:"result"`
		Error   *mcptransport.JSONRPCError `json:"error"`
	}
	require.NoError(t, json.Unmarshal(respBody, &rpcResp), "unmarshal JSON-RPC response: %s", string(respBody))
	require.Nil(t, rpcResp.Error, "unexpected JSON-RPC error: %+v", rpcResp.Error)
	require.NotEmpty(t, rpcResp.Result.Content, "expected at least one content block")
	assert.Equal(t, "text", rpcResp.Result.Content[0].Type)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &decoded),
		"unmarshal tool result text JSON: %s", rpcResp.Result.Content[0].Text)
	return rpcResp.Result, decoded
}

func ptrFloat(v float64) *float64 { return &v }
func ptrTime(v time.Time) *time.Time { return &v }

func TestMCP_FullLifecycle_Tools_Security_And_Stdio(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping MCP integration test in -short mode")
	}

	ctx := context.Background()
	env, cleanup := setupMCPTestEnv(t)
	defer cleanup()

	// Seed rich multi-source intelligence data + Pre-CVE Advisory + Team Asset.
	t1 := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2025, 3, 2, 12, 0, 0, 0, time.UTC)
	t3 := time.Date(2025, 3, 3, 8, 0, 0, 0, time.UTC)

	// 1. NVD Advisory for CVE-2025-9001 (CVSS 7.5 HIGH)
	_, err := env.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:      "nvd",
		ExternalID:      "CVE-2025-9001",
		Region:          "US",
		Title:           "Fortinet FortiOS SSL-VPN Heap Overflow",
		Summary:         "Out-of-bounds write in FortiOS SSL-VPN allows remote code execution.",
		ContentMarkdown: "Detailed NVD analysis for CVE-2025-9001.",
		SourceURL:       "https://nvd.nist.gov/vuln/detail/CVE-2025-9001",
		Severity:        domain.SeverityHigh,
		CVSSScore:       ptrFloat(7.5),
		CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		CVEIDs:          []string{"CVE-2025-9001"},
		CWEs:            []string{"CWE-787"},
		PublishedAt:     ptrTime(t1),
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "fortinet",
				ProductNorm:           "fortios",
				CPE:                   "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "7.4.0",
				VersionStartInclusive: true,
				VersionEnd:            "7.4.3",
				VersionEndInclusive:   false,
				FixedVersion:          "7.4.3",
			},
		},
		References: []ingest.ReferenceInput{
			{URL: "https://nvd.nist.gov/vuln/detail/CVE-2025-9001", RefType: "advisory", Label: "NVD"},
		},
	})
	require.NoError(t, err)

	// 2. Fortinet vendor PSIRT Advisory for CVE-2025-9001 (higher priority rank=10 -> Canonical Score 9.8 CRITICAL)
	_, err = env.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:      "fortinet",
		ExternalID:      "FG-IR-25-901",
		Region:          "GLOBAL",
		Title:           "Fortinet PSIRT Critical RCE in FortiOS SSL-VPN",
		Summary:         "Vendor confirmed critical heap-based buffer overflow.",
		ContentMarkdown: "Upgrade to FortiOS 7.4.3 or later immediately.",
		SourceURL:       "https://www.fortiguard.com/psirt/FG-IR-25-901",
		Severity:        domain.SeverityCritical,
		CVSSScore:       ptrFloat(9.8),
		CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation:     "Upgrade to FortiOS 7.4.3+",
		CVEIDs:          []string{"CVE-2025-9001"},
		PublishedAt:     ptrTime(t2),
	})
	require.NoError(t, err)

	// 3. TWCERT/CC zh-TW Advisory + CISA KEV signal for CVE-2025-9001
	_, err = env.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-202503001",
		Region:      "TW",
		Title:       "Fortinet FortiOS 遠端程式碼執行漏洞",
		Summary:     "FortiOS SSL-VPN 模組存在嚴重記憶體溢位漏洞，建議立即更新。",
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrFloat(9.8),
		CVEIDs:      []string{"CVE-2025-9001"},
		PublishedAt: ptrTime(t3),
	})
	require.NoError(t, err)

	_, err = env.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisa-kev",
		ExternalID:  "KEV-CVE-2025-9001",
		Region:      "US",
		Title:       "CISA KEV: Fortinet FortiOS RCE",
		Summary:     "Actively exploited in the wild.",
		Severity:    domain.SeverityCritical,
		CVEIDs:      []string{"CVE-2025-9001"},
		PublishedAt: ptrTime(t3),
		KEVSignal: &ingest.KEVMetadata{
			DateAdded:      ptrTime(t3),
			DueDate:        ptrTime(t3.AddDate(0, 0, 21)),
			RansomwareUse:  true,
			RequiredAction: "Apply vendor mitigations immediately.",
		},
	})
	require.NoError(t, err)

	// 4. Pre-CVE Advisory (no CVE IDs!)
	preCVEIRes, err := env.pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-202503099",
		Region:      "TW",
		Title:       "Zero-Day Edge Gateway Auth Bypass Pre-CVE Notice",
		Summary:     "Emerging auth bypass observed before CVE assignment.",
		Severity:    domain.SeverityHigh,
		PublishedAt: ptrTime(t3),
		CVEIDs:      nil,
	})
	require.NoError(t, err)
	preCVEAdvID := preCVEIRes.Advisory.ID

	// 5. Register a vulnerable FortiOS 7.4.1 Asset in defaultTeam (auto-matches CVE-2025-9001!)
	adminCtx := auth.WithPrincipal(ctx, &auth.Principal{
		ActorType: domain.ActorTypeUser,
		UserID:    env.adminUser.ID,
		Username:  env.adminUser.Username,
		OrgRole:   domain.OrgRoleAdmin,
	})
	_, err = env.assetSvc.CreateAsset(adminCtx, service.CreateAssetInput{
		TeamID:      env.defaultTeam.ID,
		Name:        "Edge Firewall FortiOS",
		AssetType:   "firmware",
		VendorNorm:  "fortinet",
		ProductNorm: "fortios",
		Version:     "7.4.1",
	})
	require.NoError(t, err)

	// Mint Scoped API Tokens for security & Trust Tier testing.
	readOnlyToken, readOnlyRec := env.mintToken(t, "readonly-agent", &env.defaultTeam.ID, []string{domain.ScopeIntelRead}, nil)
	submitToken, _ := env.mintToken(t, "submit-agent", nil, []string{domain.ScopeIntelRead, domain.ScopeIngestSubmit}, nil)
	publishToken, _ := env.mintToken(t, "publish-agent", nil, []string{domain.ScopeIntelRead, domain.ScopeIngestPublish}, nil)
	triageToken, _ := env.mintToken(t, "triage-agent", &env.defaultTeam.ID, []string{domain.ScopeIntelRead, domain.ScopeTriageWrite}, nil)

	expTime := env.nowTime.Add(5 * time.Minute)
	expiringToken, _ := env.mintToken(t, "expiring-agent", nil, []string{domain.ScopeIntelRead}, &expTime)
	revokedToken, revokedRec := env.mintToken(t, "revoked-agent", nil, []string{domain.ScopeIntelRead}, nil)
	_, err = env.repos.APITokens.Revoke(ctx, revokedRec.ID, env.nowTime)
	require.NoError(t, err)

	// --- 1. Authentication Security Checks ---
	t.Run("Authentication_Rejected_Missing_Invalid_Revoked_Expired", func(t *testing.T) {
		initReq := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-03-26"}}

		// Missing Authorization header -> 401
		resp, body := env.postMCP(t, "", "", initReq)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Contains(t, string(body), `"code":-32001`)

		// Invalid token -> 401
		resp, _ = env.postMCP(t, "secra_deadbeef_000000000000000000000000000000000000000000000000", "", initReq)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

		// Revoked token -> 401
		resp, body = env.postMCP(t, revokedToken, "", initReq)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Contains(t, strings.ToLower(string(body)), "revoked")

		// Expired token -> 401 (advance test clock)
		origNow := env.nowTime
		env.nowTime = expTime.Add(time.Minute)
		resp, body = env.postMCP(t, expiringToken, "", initReq)
		env.nowTime = origNow
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Contains(t, strings.ToLower(string(body)), "expired")
	})

	// --- 2. Streamable HTTP Protocol Lifecycle ---
	var sessionID string
	t.Run("StreamableHTTP_Protocol_Handshake_Batch_And_Methods", func(t *testing.T) {
		// Initialize
		resp, body := env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "initialize",
			"params": map[string]any{
				"protocolVersion": "2025-03-26",
				"clientInfo":      map[string]any{"name": "test-agent", "version": "1.0"},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		sessionID = resp.Header.Get(mcptransport.HeaderSessionID)
		assert.NotEmpty(t, sessionID, "initialize should issue Mcp-Session-Id header")
		assert.Equal(t, mcptransport.ProtocolVersion, resp.Header.Get(mcptransport.HeaderProtocolVersion))

		var initResp struct {
			Result mcptransport.InitializeResult `json:"result"`
		}
		require.NoError(t, json.Unmarshal(body, &initResp))
		assert.Equal(t, "2025-03-26", initResp.Result.ProtocolVersion)
		assert.Equal(t, "secra-mcp", initResp.Result.ServerInfo.Name)
		assert.Equal(t, "2.0.0-test", initResp.Result.ServerInfo.Version)
		require.NotNil(t, initResp.Result.Capabilities.Tools)

		// notifications/initialized -> 202 Accepted (no body)
		resp, body = env.postMCP(t, readOnlyToken, sessionID, map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/initialized",
		})
		assert.Equal(t, http.StatusAccepted, resp.StatusCode)
		assert.Empty(t, body)

		// tools/list -> all 6 core tools with JSON schemas
		resp, body = env.postMCP(t, readOnlyToken, sessionID, map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/list",
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var listResp struct {
			Result mcptransport.ToolsListResult `json:"result"`
		}
		require.NoError(t, json.Unmarshal(body, &listResp))
		require.Len(t, listResp.Result.Tools, 6)

		toolNames := make(map[string]mcptransport.ToolDefinition, 6)
		for _, td := range listResp.Result.Tools {
			toolNames[td.Name] = td
			assert.Equal(t, "object", td.InputSchema["type"], "tool %s must have object inputSchema", td.Name)
			assert.NotEmpty(t, td.InputSchema["properties"], "tool %s must declare properties", td.Name)
		}
		for _, expected := range []string{
			mcptransport.ToolSearchVulnerabilities,
			mcptransport.ToolGetCVEDossier,
			mcptransport.ToolListAdvisories,
			mcptransport.ToolCheckExposure,
			mcptransport.ToolSubmitAdvisory,
			mcptransport.ToolUpdateTriageStatus,
		} {
			assert.Contains(t, toolNames, expected)
		}

		// JSON-RPC batch request: [ping, notifications/initialized]
		resp, body = env.postMCP(t, readOnlyToken, sessionID, []map[string]any{
			{"jsonrpc": "2.0", "id": "b1", "method": "ping"},
			{"jsonrpc": "2.0", "method": "notifications/initialized"},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var batchResp []mcptransport.JSONRPCResponse
		require.NoError(t, json.Unmarshal(body, &batchResp))
		require.Len(t, batchResp, 1)
		assert.Equal(t, `"b1"`, string(batchResp[0].ID))

		// GET /mcp -> 405 Method Not Allowed
		getReq, err := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/mcp", nil)
		require.NoError(t, err)
		getReq.Header.Set("Authorization", "Bearer "+readOnlyToken)
		getResp, err := env.httpSrv.Client().Do(getReq)
		require.NoError(t, err)
		_ = getResp.Body.Close()
		assert.Equal(t, http.StatusMethodNotAllowed, getResp.StatusCode)

		// DELETE /mcp closes session -> subsequent POST with closed session ID returns 404
		delReq, err := http.NewRequest(http.MethodDelete, env.httpSrv.URL+"/mcp", nil)
		require.NoError(t, err)
		delReq.Header.Set("Authorization", "Bearer "+readOnlyToken)
		delReq.Header.Set(mcptransport.HeaderSessionID, sessionID)
		delResp, err := env.httpSrv.Client().Do(delReq)
		require.NoError(t, err)
		_ = delResp.Body.Close()
		assert.Equal(t, http.StatusNoContent, delResp.StatusCode)

		resp, _ = env.postMCP(t, readOnlyToken, sessionID, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "ping"})
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	// --- 3. Read-Only Token (intel:read) Succeeds on 4 Read Tools & REJECTED on 2 Write Tools ---
	t.Run("ReadOnlyToken_4ReadTools_Pass_2WriteTools_Rejected", func(t *testing.T) {
		// Tool 1: search_vulnerabilities (multilingual zh-TW + is_kev)
		resp, body := env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      10,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolSearchVulnerabilities,
				"arguments": map[string]any{
					"query":    "遠端程式碼執行",
					"is_kev":   true,
					"severity": "CRITICAL",
					"region":   "TW",
					"vendor":   "fortinet",
					"limit":    10,
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload := decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, float64(1), payload["total"])
		vulns := payload["vulnerabilities"].([]any)
		require.Len(t, vulns, 1)
		firstVuln := vulns[0].(map[string]any)
		assert.Equal(t, "CVE-2025-9001", firstVuln["cve_id"])
		assert.Equal(t, true, firstVuln["is_kev"])

		// Tool 2: get_cve_dossier (defaults team_id to readOnlyToken's bound defaultTeam!)
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      11,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolGetCVEDossier,
				"arguments": map[string]any{
					"cve_id": "CVE-2025-9001",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		vulnObj := payload["vulnerability"].(map[string]any)
		assert.Equal(t, "CVE-2025-9001", vulnObj["cve_id"])
		assert.Equal(t, float64(9.8), vulnObj["canonical_cvss_score"])
		scoreMatrix := payload["score_matrix"].([]any)
		assert.GreaterOrEqual(t, len(scoreMatrix), 3)
		exposures := payload["exposures"].([]any)
		require.Len(t, exposures, 1, "bound team's FortiOS 7.4.1 exposure should be included in dossier")

		// Tool 2b: team-bound token cannot request another team's dossier context
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      111,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolGetCVEDossier,
				"arguments": map[string]any{
					"cve_id":  "CVE-2025-9001",
					"team_id": env.otherTeam.ID.String(),
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.True(t, toolRes.IsError)
		assert.Equal(t, "permission_denied", payload["code"])

		// Tool 3: list_advisories with has_cve=false (Pre-CVE Advisories!)
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      12,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolListAdvisories,
				"arguments": map[string]any{
					"region":  "TW",
					"has_cve": false,
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		advs := payload["advisories"].([]any)
		require.Len(t, advs, 1)
		assert.Equal(t, "TVN-202503099", advs[0].(map[string]any)["external_id"])

		// Tool 4a: check_exposure ad-hoc vulnerable version -> confirmed_affected
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      13,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolCheckExposure,
				"arguments": map[string]any{
					"vendor":  "fortinet",
					"product": "fortios",
					"version": "7.4.2",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, "ad_hoc", payload["mode"])
		assert.Equal(t, float64(1), payload["confirmed_count"])

		// Tool 4b: check_exposure ad-hoc patched version -> 0 matches
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      14,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolCheckExposure,
				"arguments": map[string]any{
					"vendor":  "fortinet",
					"product": "fortios",
					"version": "7.4.5",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, float64(0), payload["total"])

		// Tool 4c: check_exposure team inventory (explicit team_id slug)
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      15,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolCheckExposure,
				"arguments": map[string]any{
					"team_id": env.defaultTeam.Slug,
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, "team_inventory", payload["mode"])
		assert.Equal(t, float64(1), payload["confirmed_count"])

		// Tool 5: submit_advisory with read-only token -> REJECTED!
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      16,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolSubmitAdvisory,
				"arguments": map[string]any{
					"title":    "Unauthorized Agent Submission",
					"severity": "HIGH",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.True(t, toolRes.IsError)
		assert.Equal(t, "permission_denied", payload["code"])

		// Tool 6: update_triage_status with read-only token -> REJECTED!
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      17,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolUpdateTriageStatus,
				"arguments": map[string]any{
					"cve_id":        "CVE-2025-9001",
					"status":        "investigating",
					"note_markdown": "Should be denied",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.True(t, toolRes.IsError)
		assert.Equal(t, "permission_denied", payload["code"])
	})

	// --- 4. Trust Tier Enforcement for submit_advisory (ingest:submit vs ingest:publish) ---
	t.Run("SubmitAdvisory_TrustTier_Submit_PendingReview_vs_Publish_CanonicalScore", func(t *testing.T) {
		// ingest:submit -> lands in pending_review and does NOT create/update CVE-2025-9991 canonical record
		resp, body := env.postMCP(t, submitToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      20,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolSubmitAdvisory,
				"arguments": map[string]any{
					"external_id": "AGENT-SUB-001",
					"title":       "Unverified Agent Finding for CVE-2025-9991",
					"summary":     "Needs analyst review.",
					"region":      "US",
					"severity":    "HIGH",
					"cvss_score":  8.1,
					"cve_ids":     []string{"CVE-2025-9991"},
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload := decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, string(domain.ReviewStatusPendingReview), payload["review_status"])
		assert.Equal(t, string(domain.TrustTierReviewRequired), payload["trust_tier"])

		// Confirm pending_review did NOT create canonical vulnerability CVE-2025-9991
		_, err := env.repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2025-9991")
		assert.ErrorIs(t, err, domain.ErrNotFound)

		// ingest:publish -> publishes immediately AND computes Canonical Score for CVE-2025-9992!
		resp, body = env.postMCP(t, publishToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      21,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolSubmitAdvisory,
				"arguments": map[string]any{
					"external_id":      "AGENT-PUB-001",
					"title":            "Trusted SOC Agent Advisory for CVE-2025-9992",
					"summary":          "Verified high-confidence RCE advisory.",
					"content_markdown": "Apply patch v2.1.0.",
					"region":           "EU",
					"severity":         "CRITICAL",
					"cvss_score":       9.4,
					"cve_ids":          []string{"CVE-2025-9992"},
					"affected_packages": []map[string]any{
						{
							"vendor":        "acme",
							"product":       "gateway",
							"version_end":   "2.1.0",
							"fixed_version": "2.1.0",
						},
					},
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, string(domain.ReviewStatusPublished), payload["review_status"])
		assert.Equal(t, string(domain.TrustTierTrusted), payload["trust_tier"])

		vuln, err := env.repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2025-9992")
		require.NoError(t, err)
		assert.Equal(t, domain.SeverityCritical, vuln.CanonicalSeverity)
		require.NotNil(t, vuln.CanonicalCVSSScore)
		assert.InDelta(t, 9.4, *vuln.CanonicalCVSSScore, 0.001)
	})

	// --- 5. triage:write Token Updates Triage Status & Appends Attributed Triage Note ---
	t.Run("UpdateTriageStatus_CVE_And_PreCVE_WithAttributedNote", func(t *testing.T) {
		// Triage a CVE (defaults team_id to triageToken's bound defaultTeam)
		resp, body := env.postMCP(t, triageToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      30,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolUpdateTriageStatus,
				"arguments": map[string]any{
					"cve_id":        "CVE-2025-9001",
					"status":        "investigating",
					"note_markdown": "SOC Agent verified vulnerable FortiOS 7.4.1 on edge firewall; patch scheduled.",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload := decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		triageRec := payload["triage_record"].(map[string]any)
		assert.Equal(t, "investigating", triageRec["status"])
		triageNote := payload["triage_note"].(map[string]any)
		assert.Equal(t, "agent", triageNote["author_type"])
		assert.Contains(t, triageNote["body_markdown"], "SOC Agent verified")

		// Triage a Pre-CVE Advisory
		resp, body = env.postMCP(t, triageToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      31,
			"method":  "tools/call",
			"params": map[string]any{
				"name": mcptransport.ToolUpdateTriageStatus,
				"arguments": map[string]any{
					"advisory_id":   preCVEAdvID.String(),
					"status":        "mitigated",
					"note_markdown": "WAF virtual patch deployed for Pre-CVE notice.",
				},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, "mitigated", payload["triage_record"].(map[string]any)["status"])

		// Verify dossier now includes the triage record & note
		resp, body = env.postMCP(t, readOnlyToken, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      32,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      mcptransport.ToolGetCVEDossier,
				"arguments": map[string]any{"cve_id": "CVE-2025-9001"},
			},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		toolRes, payload = decodeToolCallOutput(t, body)
		assert.False(t, toolRes.IsError)
		assert.Equal(t, "investigating", payload["triage_record"].(map[string]any)["status"])
		notes := payload["triage_notes"].([]any)
		require.Len(t, notes, 1)
	})

	// --- 6. Direct Stdio Transport (ServeStdio) ---
	t.Run("Stdio_DirectTransport_Compliance", func(t *testing.T) {
		principal, err := env.authenticator.AuthenticateBearer(ctx, "Bearer "+readOnlyToken)
		require.NoError(t, err)

		inputLines := strings.Join([]string{
			`{"jsonrpc":"2.0","id":101,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":102,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"get_cve_dossier","arguments":{"cve_id":"CVE-2025-9001"}}}`,
		}, "\n") + "\n"

		var outBuf, errBuf bytes.Buffer
		err = mcptransport.ServeStdio(ctx, env.mcpServer, principal, strings.NewReader(inputLines), &outBuf, &errBuf)
		require.NoError(t, err)
		assert.Empty(t, errBuf.String())

		// Expect exactly 3 JSON lines (notification produces zero output)
		var lines []string
		sc := bufio.NewScanner(&outBuf)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		require.NoError(t, sc.Err())
		require.Len(t, lines, 3)

		assert.Contains(t, lines[0], `"protocolVersion":"2025-03-26"`)
		assert.Contains(t, lines[1], `"search_vulnerabilities"`)
		toolRes, payload := decodeToolCallOutput(t, []byte(lines[2]))
		assert.False(t, toolRes.IsError)
		assert.Equal(t, "CVE-2025-9001", payload["vulnerability"].(map[string]any)["cve_id"])
	})

	// --- 7. Verify audit_logs Records Exist for MCP Tool Calls ---
	t.Run("AuditLogs_Recorded_For_MCP_Tool_Calls", func(t *testing.T) {
		logs, total, err := env.repos.AuditLogs.List(ctx, domain.AuditLogFilter{
			Page: domain.PageRequest{Page: 1, PageSize: 100},
		})
		require.NoError(t, err)
		require.Greater(t, total, int64(0))

		seenActions := make(map[string]bool)
		var foundTokenAttribution bool
		for _, entry := range logs {
			if strings.HasPrefix(entry.Action, "mcp.tool.") {
				seenActions[entry.Action] = true
				assert.Equal(t, domain.ActorTypeAgent, entry.ActorType)
				assert.NotNil(t, entry.TokenID, "MCP tool audit log must record token_id")
				if entry.TokenID != nil && *entry.TokenID == readOnlyRec.ID {
					foundTokenAttribution = true
				}
			}
		}

		for _, expectedAction := range []string{
			"mcp.tool.search_vulnerabilities",
			"mcp.tool.get_cve_dossier",
			"mcp.tool.list_advisories",
			"mcp.tool.check_exposure",
			"mcp.tool.submit_advisory",
			"mcp.tool.update_triage_status",
		} {
			assert.True(t, seenActions[expectedAction], "expected audit_logs entry for %s", expectedAction)
		}
		assert.True(t, foundTokenAttribution, "expected audit_logs entry attributed to readOnlyToken ID")
	})
}
