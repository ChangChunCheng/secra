package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpcli "github.com/ChangChunCheng/secra/cmd/cli/mcp"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	mcptransport "github.com/ChangChunCheng/secra/internal/transport/mcp"
)

func TestMCPStdioCLI_RemoteProxyMode(t *testing.T) {
	// Issue a valid JWT accepted by Authenticator so we can exercise full auth + proxy without Postgres.
	jwtMgr, err := auth.NewJWTManager("cli-test-jwt-secret-key-32-chars", time.Hour)
	require.NoError(t, err)
	testUser := &domain.User{
		ID:       uuid.New(),
		Username: "agent-owner",
		Email:    "agent-owner@secra.local",
		OrgRole:  domain.OrgRoleAnalyst,
	}
	rawToken, _, err := jwtMgr.Issue(testUser)
	require.NoError(t, err)

	authenticator := auth.NewAuthenticator(jwtMgr, nil, nil)
	mcpSrv := mcptransport.NewServer(mcptransport.ServerDeps{
		Authenticator: authenticator,
		ServerVersion: "2.0.0-cli-test",
	})

	var sawSessionHeader bool
	var sawDelete bool
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Header.Get(mcptransport.HeaderSessionID) != "" {
			sawSessionHeader = true
		}
		if r.Method == http.MethodDelete && r.Header.Get(mcptransport.HeaderSessionID) != "" {
			sawDelete = true
		}
		mcpSrv.HTTPHandler().ServeHTTP(w, r)
	}))
	defer httpSrv.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	cmd := mcpcli.NewMCPCommandWithOptions(mcpcli.Options{
		HTTPClient: httpSrv.Client(),
	})
	cmd.SetIn(strings.NewReader(input))
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"stdio", "--url", httpSrv.URL + "/mcp", "--token", rawToken})

	require.NoError(t, cmd.Execute())
	assert.Empty(t, stderr.String(), "expected zero proxy errors on stderr")
	assert.True(t, sawSessionHeader, "proxy must propagate Mcp-Session-Id after initialize")
	assert.True(t, sawDelete, "proxy should cleanly close MCP session on EOF")

	lines := scanLines(t, &stdout)
	require.Len(t, lines, 3, "notifications/initialized must produce no stdout line")

	var initResp struct {
		ID     int                           `json:"id"`
		Result mcptransport.InitializeResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &initResp))
	assert.Equal(t, 1, initResp.ID)
	assert.Equal(t, mcptransport.ProtocolVersion, initResp.Result.ProtocolVersion)
	assert.Equal(t, "secra-mcp", initResp.Result.ServerInfo.Name)

	var listResp struct {
		ID     int                          `json:"id"`
		Result mcptransport.ToolsListResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &listResp))
	assert.Equal(t, 2, listResp.ID)
	assert.Len(t, listResp.Result.Tools, 6)

	var pingResp struct {
		ID     int            `json:"id"`
		Result map[string]any `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[2]), &pingResp))
	assert.Equal(t, 3, pingResp.ID)
}

func TestMCPStdioCLI_DirectLocalMode(t *testing.T) {
	tokenID := uuid.New()
	principal := &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    uuid.New(),
		Username:  "local-agent",
		OrgRole:   domain.OrgRoleMember,
		TokenID:   &tokenID,
		Scopes:    []string{domain.ScopeIntelRead},
	}

	var cleanupCalled bool
	cmd := mcpcli.NewMCPCommandWithOptions(mcpcli.Options{
		DirectFactory: func(_ context.Context, rawToken string, logger *slog.Logger) (*mcptransport.Server, *auth.Principal, func(), error) {
			assert.Equal(t, "secra_test_direct_token", rawToken)
			logger.Info("direct local mode diagnostic log must go to stderr only")
			srv := mcptransport.NewServer(mcptransport.ServerDeps{
				ServerVersion: "2.0.0-direct-test",
				Logger:        logger,
			})
			return srv, principal, func() { cleanupCalled = true }, nil
		},
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"d1","method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":"d2","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":"d3","method":"tools/call","params":{"name":"submit_advisory","arguments":{"title":"Blocked"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	cmd.SetIn(strings.NewReader(input))
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"stdio", "--direct", "--token", "secra_test_direct_token"})

	require.NoError(t, cmd.Execute())
	assert.True(t, cleanupCalled, "direct mode cleanup must run on exit")
	assert.Contains(t, stderr.String(), "direct local mode diagnostic log", "diagnostics must go to stderr")

	// Verify stdout contains strictly valid single-line JSON-RPC messages (no log lines!).
	lines := scanLines(t, &stdout)
	require.Len(t, lines, 3)
	for i, line := range lines {
		assert.True(t, json.Valid([]byte(line)), "stdout line %d must be valid JSON: %s", i, line)
	}

	// Verify read-only intel:read agent was rejected on submit_advisory in direct mode too.
	var callResp struct {
		Result mcptransport.CallToolResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[2]), &callResp))
	assert.True(t, callResp.Result.IsError)
	assert.Contains(t, callResp.Result.Content[0].Text, "permission_denied")
}

func TestMCPStdioCLI_RequiresToken(t *testing.T) {
	t.Setenv("SECRA_API_TOKEN", "")
	cmd := mcpcli.NewMCPCommand()
	cmd.SetArgs([]string{"stdio"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--token")
}

func scanLines(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	var lines []string
	sc := bufio.NewScanner(buf)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			lines = append(lines, sc.Text())
		}
	}
	require.NoError(t, sc.Err())
	return lines
}
