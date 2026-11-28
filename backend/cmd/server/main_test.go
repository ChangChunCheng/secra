package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/cmd/cli/health"
	"github.com/ChangChunCheng/secra/internal/config"
	mcptransport "github.com/ChangChunCheng/secra/internal/transport/mcp"
)

func TestRegisterV2GatewayHandlers(t *testing.T) {
	ctx := context.Background()
	mux := runtime.NewServeMux()

	registrations := []struct {
		name string
		fn   func() error
	}{
		{"AuthService", func() error {
			return secrav2.RegisterAuthServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAuthServiceServer{})
		}},
		{"TeamService", func() error {
			return secrav2.RegisterTeamServiceHandlerServer(ctx, mux, &secrav2.UnimplementedTeamServiceServer{})
		}},
		{"SourceService", func() error {
			return secrav2.RegisterSourceServiceHandlerServer(ctx, mux, &secrav2.UnimplementedSourceServiceServer{})
		}},
		{"AdvisoryService", func() error {
			return secrav2.RegisterAdvisoryServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAdvisoryServiceServer{})
		}},
		{"VulnerabilityService", func() error {
			return secrav2.RegisterVulnerabilityServiceHandlerServer(ctx, mux, &secrav2.UnimplementedVulnerabilityServiceServer{})
		}},
		{"AssetService", func() error {
			return secrav2.RegisterAssetServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAssetServiceServer{})
		}},
		{"AlertService", func() error {
			return secrav2.RegisterAlertServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAlertServiceServer{})
		}},
	}

	for _, reg := range registrations {
		if err := reg.fn(); err != nil {
			t.Fatalf("failed to register %s gateway handler: %v", reg.name, err)
		}
	}
}

func TestUnifiedV2Server_EndToEndSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping full server smoke test in -short mode")
	}

	ctx := context.Background()
	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_server_smoke"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start pgvector/pgvector:pg17 container")
	defer func() { _ = pgContainer.Terminate(context.Background()) }()

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err, "get postgres connection string")

	cfg := &config.AppConfig{
		GRPCPort:    "127.0.0.1:0",
		HTTPPort:    "127.0.0.1:0",
		PostgresDSN: dsn,
		JWTConfig: config.JWTConfig{
			Secret: "smoke-test-jwt-secret-key-32-bytes",
			Expiry: time.Hour,
		},
		DefaultAdminUsername: "admin",
		DefaultAdminPassword: "smoke-admin-password",
		AutoMigrate:          true,
		CORSAllowedOrigins:   []string{"http://localhost:3000"},
		Collector: config.CollectorConfig{
			Enabled:      false,
			BackfillDays: 90,
		},
	}

	app, err := NewApp(ctx, AppOptions{
		Config:            cfg,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableCollectors: true,
	})
	require.NoError(t, err, "initialize unified v2 App")
	require.NoError(t, app.Start(ctx), "start unified v2 App")
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require.NoError(t, app.Shutdown(shutdownCtx))
	}()

	// Verify all 9 built-in collectors + 3 dynamic factories are registered in CollectorRegistry.
	assert.Len(t, app.CollectorRegistry.List(), 9)
	assert.True(t, app.CollectorRegistry.HasProtocolFactory("csaf_2_0"))
	assert.True(t, app.CollectorRegistry.HasProtocolFactory("rss"))
	assert.True(t, app.CollectorRegistry.HasProtocolFactory("atom"))

	baseURL := "http://" + app.HTTPAddr
	httpClient := &http.Client{Timeout: 10 * time.Second}

	// 1. GET /healthz & GET /readyz
	resp, body := doHTTPJSON(t, httpClient, http.MethodGet, baseURL+"/healthz", "", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, string(body), `"status":"ok"`)

	resp, body = doHTTPJSON(t, httpClient, http.MethodGet, baseURL+"/readyz", "", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, string(body), `"database":"ok"`)

	// 2. Verify `secra health check --type http` and `--type grpc` CLI commands against live server!
	var healthOut bytes.Buffer
	httpHealthCmd := health.NewHealthCommand()
	httpHealthCmd.SetOut(&healthOut)
	httpHealthCmd.SetArgs([]string{"check", "--type", "http", "--url", baseURL + "/healthz"})
	require.NoError(t, httpHealthCmd.Execute())
	assert.Contains(t, healthOut.String(), "OK")

	healthOut.Reset()
	grpcHealthCmd := health.NewHealthCommand()
	grpcHealthCmd.SetOut(&healthOut)
	grpcHealthCmd.SetArgs([]string{"check", "--type", "grpc", "--addr", app.GRPCAddr})
	require.NoError(t, grpcHealthCmd.Execute())
	assert.Contains(t, healthOut.String(), "SERVING")

	// 3. Unauthenticated GET /api/v2/auth/me -> 401
	resp, _ = doHTTPJSON(t, httpClient, http.MethodGet, baseURL+"/api/v2/auth/me", "", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// 4. POST /api/v2/auth/login -> JWT accessToken
	resp, body = doHTTPJSON(t, httpClient, http.MethodPost, baseURL+"/api/v2/auth/login", "", map[string]any{
		"username": "admin",
		"password": "smoke-admin-password",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login body: %s", string(body))

	var loginResp struct {
		AccessToken string `json:"accessToken"`
		User        struct {
			Username string `json:"username"`
			OrgRole  string `json:"orgRole"`
		} `json:"user"`
	}
	require.NoError(t, json.Unmarshal(body, &loginResp))
	require.NotEmpty(t, loginResp.AccessToken)
	assert.Equal(t, "admin", loginResp.User.Username)

	// 5. GET /api/v2/auth/me with Bearer JWT
	resp, body = doHTTPJSON(t, httpClient, http.MethodGet, baseURL+"/api/v2/auth/me", loginResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "me body: %s", string(body))
	var meResp struct {
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		Teams []struct {
			TeamSlug string `json:"teamSlug"`
		} `json:"teams"`
	}
	require.NoError(t, json.Unmarshal(body, &meResp))
	assert.Equal(t, "admin", meResp.User.Username)
	require.NotEmpty(t, meResp.Teams)
	assert.Equal(t, "default", meResp.Teams[0].TeamSlug)

	// 6. GET /api/v2/sources -> returns all 11 seeded built-in Sources
	resp, body = doHTTPJSON(t, httpClient, http.MethodGet, baseURL+"/api/v2/sources", loginResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "sources body: %s", string(body))
	var sourcesResp struct {
		Sources []struct {
			Slug string `json:"slug"`
		} `json:"sources"`
	}
	require.NoError(t, json.Unmarshal(body, &sourcesResp))
	assert.Len(t, sourcesResp.Sources, 11)

	// 7. Mint a Scoped API Token via REST POST /api/v2/tokens and authenticate to POST /mcp!
	resp, body = doHTTPJSON(t, httpClient, http.MethodPost, baseURL+"/api/v2/tokens", loginResp.AccessToken, map[string]any{
		"name":   "smoke-mcp-agent",
		"scopes": []string{"intel:read"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "create token body: %s", string(body))
	var tokenResp struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(body, &tokenResp))
	require.True(t, len(tokenResp.Token) > 10 && tokenResp.Token[:6] == "secra_")

	// 8. POST /mcp unauthenticated -> 401
	resp, _ = doHTTPJSON(t, httpClient, http.MethodPost, baseURL+"/mcp", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// 9. POST /mcp initialize + tools/list with Scoped API Token
	resp, body = doHTTPJSON(t, httpClient, http.MethodPost, baseURL+"/mcp", tokenResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "mcp init body: %s", string(body))
	sessionID := resp.Header.Get(mcptransport.HeaderSessionID)
	assert.NotEmpty(t, sessionID)

	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tokenResp.Token)
	req.Header.Set(mcptransport.HeaderSessionID, sessionID)
	toolsResp, err := httpClient.Do(req)
	require.NoError(t, err)
	toolsBody, err := io.ReadAll(toolsResp.Body)
	_ = toolsResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, toolsResp.StatusCode)

	var listResult struct {
		Result mcptransport.ToolsListResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal(toolsBody, &listResult))
	assert.Len(t, listResult.Result.Tools, 6)
}

func doHTTPJSON(t *testing.T, client *http.Client, method, urlStr, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, urlStr, bodyReader)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, respBody
}
