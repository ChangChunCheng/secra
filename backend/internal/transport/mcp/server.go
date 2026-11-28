package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
)

const serverInstructions = "SECRA v2 enterprise vulnerability intelligence MCP server. " +
	"Use search_vulnerabilities, get_cve_dossier, list_advisories, and check_exposure to inspect " +
	"cross-region/vendor Vulnerability intelligence, Pre-CVE Advisories, and Team Exposures. " +
	"Write tools (submit_advisory, update_triage_status) enforce Scoped API Token permissions and Trust Tiers."

// ServerDeps wires application services, auth, and audit logging into the native Go MCP Server.
type ServerDeps struct {
	Vulnerabilities *service.VulnerabilityService
	Advisories      *service.AdvisoryService
	Assets          *service.AssetService
	Teams           domain.TeamRepository
	Searcher        search.SearchProvider
	Authenticator   *auth.Authenticator
	Audit           *auth.AuditLogger
	ServerVersion   string
	Logger          *slog.Logger
}

type toolExecResult struct {
	Payload      any
	ResourceType string
	ResourceID   string
	AuditMeta    map[string]any
}

type toolHandlerFunc func(ctx context.Context, principal *auth.Principal, args json.RawMessage) (*toolExecResult, error)

type registeredTool struct {
	def     ToolDefinition
	handler toolHandlerFunc
}

type sessionState struct {
	id         string
	userID     uuid.UUID
	createdAt  time.Time
	lastSeenAt time.Time
	closed     bool
}

// Server implements SECRA's native Go Model Context Protocol (MCP 2025-03-26) server
// over Streamable HTTP (/mcp) and CLI stdio transports, calling shared domain services directly.
type Server struct {
	vulnerabilities *service.VulnerabilityService
	advisories      *service.AdvisoryService
	assets          *service.AssetService
	teams           domain.TeamRepository
	searcher        search.SearchProvider
	authenticator   *auth.Authenticator
	audit           *auth.AuditLogger
	version         string
	logger          *slog.Logger

	tools     []ToolDefinition
	toolByKey map[string]registeredTool

	sessionMu sync.RWMutex
	sessions  map[string]*sessionState
}

// NewServer constructs a native Go MCP Server wired to SECRA v2 application services.
func NewServer(deps ServerDeps) *Server {
	ver := strings.TrimSpace(deps.ServerVersion)
	if ver == "" {
		ver = config.Version
	}
	if ver == "" {
		ver = "dev"
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		vulnerabilities: deps.Vulnerabilities,
		advisories:      deps.Advisories,
		assets:          deps.Assets,
		teams:           deps.Teams,
		searcher:        deps.Searcher,
		authenticator:   deps.Authenticator,
		audit:           deps.Audit,
		version:         ver,
		logger:          logger,
		toolByKey:       make(map[string]registeredTool),
		sessions:        make(map[string]*sessionState),
	}
	s.registerCoreTools()
	return s
}

// Authenticator returns the configured Bearer Authenticator used by HTTP and direct stdio transports.
func (s *Server) Authenticator() *auth.Authenticator {
	return s.authenticator
}

// Tools returns a defensive copy of all registered MCP ToolDefinitions.
func (s *Server) Tools() []ToolDefinition {
	out := make([]ToolDefinition, len(s.tools))
	copy(out, s.tools)
	return out
}

func (s *Server) registerTool(def ToolDefinition, handler toolHandlerFunc) {
	s.tools = append(s.tools, def)
	s.toolByKey[def.Name] = registeredTool{
		def:     def,
		handler: handler,
	}
}

// HandleRawMessage parses and dispatches a single JSON-RPC 2.0 message or a JSON-RPC batch array.
// Returns (responseBytes, hasResponse, marshalErr). When hasResponse is false, the input contained
// only notifications and no JSON-RPC response should be sent.
func (s *Server) HandleRawMessage(ctx context.Context, raw []byte) ([]byte, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return marshalJSONRPCResponse(NewErrorResponse(nil, CodeParseError, "empty JSON-RPC payload", nil))
	}

	if trimmed[0] == '[' {
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return marshalJSONRPCResponse(NewErrorResponse(nil, CodeParseError, "invalid JSON-RPC batch payload", nil))
		}
		if len(rawItems) == 0 {
			return marshalJSONRPCResponse(NewErrorResponse(nil, CodeInvalidRequest, "empty JSON-RPC batch", nil))
		}

		responses := make([]*JSONRPCResponse, 0, len(rawItems))
		for _, item := range rawItems {
			var req JSONRPCRequest
			if err := json.Unmarshal(item, &req); err != nil {
				responses = append(responses, NewErrorResponse(nil, CodeInvalidRequest, "invalid JSON-RPC request in batch", nil))
				continue
			}
			if resp, ok := s.HandleRequest(ctx, &req); ok && resp != nil {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			return nil, false, nil
		}
		out, err := json.Marshal(responses)
		if err != nil {
			return nil, false, err
		}
		return out, true, nil
	}

	var req JSONRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return marshalJSONRPCResponse(NewErrorResponse(nil, CodeParseError, "invalid JSON-RPC payload", nil))
	}
	resp, ok := s.HandleRequest(ctx, &req)
	if !ok || resp == nil {
		return nil, false, nil
	}
	return marshalJSONRPCResponse(resp)
}

func marshalJSONRPCResponse(resp *JSONRPCResponse) ([]byte, bool, error) {
	out, err := json.Marshal(resp)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// HandleRequest dispatches a single parsed JSON-RPC 2.0 request or notification.
// Notifications return (nil, false).
func (s *Server) HandleRequest(ctx context.Context, req *JSONRPCRequest) (*JSONRPCResponse, bool) {
	if req == nil {
		return NewErrorResponse(nil, CodeInvalidRequest, "request must not be nil", nil), true
	}
	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		if req.IsNotification() && req.JSONRPC == JSONRPCVersion && strings.HasPrefix(req.Method, "notifications/") {
			return nil, false
		}
		return NewErrorResponse(req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 request: jsonrpc=\"2.0\" and method are required", nil), true
	}

	method := strings.TrimSpace(req.Method)
	switch method {
	case "initialize":
		return s.handleInitialize(req), true

	case "notifications/initialized", "notifications/cancelled":
		// Notifications MUST NOT elicit a JSON-RPC response.
		return nil, false

	case "ping":
		if req.IsNotification() {
			return nil, false
		}
		return NewResultResponse(req.ID, map[string]any{}), true

	case "tools/list":
		if req.IsNotification() {
			return nil, false
		}
		return NewResultResponse(req.ID, ToolsListResult{
			Tools: s.Tools(),
		}), true

	case "tools/call":
		if req.IsNotification() {
			return nil, false
		}
		return s.handleToolsCall(ctx, req), true

	default:
		if req.IsNotification() {
			return nil, false
		}
		return NewErrorResponse(req.ID, CodeMethodNotFound, fmt.Sprintf("method %q not found", method), nil), true
	}
}

func (s *Server) handleInitialize(req *JSONRPCRequest) *JSONRPCResponse {
	if len(bytes.TrimSpace(req.Params)) > 0 {
		var params InitializeParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return NewErrorResponse(req.ID, CodeInvalidParams, fmt.Sprintf("invalid initialize params: %v", err), nil)
		}
	}

	return NewResultResponse(req.ID, InitializeResult{
		ProtocolVersion: ProtocolVersion,
		Capabilities: ServerCapabilities{
			Tools: &ToolsCapability{
				ListChanged: false,
			},
		},
		ServerInfo: ServerInfo{
			Name:    ServerName,
			Version: s.version,
		},
		Instructions: serverInstructions,
	})
}

func (s *Server) handleToolsCall(ctx context.Context, req *JSONRPCRequest) *JSONRPCResponse {
	principal, err := auth.MustPrincipal(ctx)
	if err != nil {
		return NewErrorResponse(req.ID, CodeUnauthorized, "authentication required to invoke MCP tools", nil)
	}

	var params CallToolParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return NewErrorResponse(req.ID, CodeInvalidParams, fmt.Sprintf("invalid tools/call params: %v", err), nil)
	}

	toolName := strings.TrimSpace(params.Name)
	if toolName == "" {
		return NewErrorResponse(req.ID, CodeInvalidParams, "tool name is required", nil)
	}

	tool, ok := s.toolByKey[toolName]
	if !ok {
		return NewErrorResponse(req.ID, CodeInvalidParams, fmt.Sprintf("unknown tool %q", toolName), nil)
	}

	args := bytes.TrimSpace(params.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = json.RawMessage(`{}`)
	}

	started := time.Now()
	execRes, execErr := tool.handler(ctx, principal, args)
	durationMS := time.Since(started).Milliseconds()

	if execErr != nil {
		errCode, errMsg := classifyToolError(execErr)
		s.recordToolAudit(ctx, toolName, "mcp_tool", toolName, map[string]any{
			"status":      "error",
			"error_code":  errCode,
			"error":       errMsg,
			"duration_ms": durationMS,
		})

		toolRes, marshalErr := NewJSONToolResult(map[string]any{
			"error": errMsg,
			"code":  errCode,
		}, true)
		if marshalErr != nil {
			return NewErrorResponse(req.ID, CodeInternalError, "failed to serialize tool error result", nil)
		}
		return NewResultResponse(req.ID, toolRes)
	}

	resourceType := "mcp_tool"
	resourceID := toolName
	auditMeta := map[string]any{
		"status":      "ok",
		"duration_ms": durationMS,
	}
	var payload any = map[string]any{}
	if execRes != nil {
		if execRes.ResourceType != "" {
			resourceType = execRes.ResourceType
		}
		if execRes.ResourceID != "" {
			resourceID = execRes.ResourceID
		}
		for k, v := range execRes.AuditMeta {
			auditMeta[k] = v
		}
		if execRes.Payload != nil {
			payload = execRes.Payload
		}
	}

	s.recordToolAudit(ctx, toolName, resourceType, resourceID, auditMeta)

	toolRes, marshalErr := NewJSONToolResult(payload, false)
	if marshalErr != nil {
		return NewErrorResponse(req.ID, CodeInternalError, fmt.Sprintf("failed to serialize tool output: %v", marshalErr), nil)
	}
	return NewResultResponse(req.ID, toolRes)
}

func (s *Server) recordToolAudit(ctx context.Context, toolName, resourceType, resourceID string, meta map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, "mcp.tool."+toolName, resourceType, resourceID, meta); err != nil {
		s.logger.Warn("failed to write MCP tool audit log", "tool", toolName, "error", err)
	}
}

func classifyToolError(err error) (string, string) {
	switch {
	case errors.Is(err, domain.ErrUnauthorized):
		return "unauthorized", err.Error()
	case errors.Is(err, domain.ErrForbidden):
		return "permission_denied", err.Error()
	case errors.Is(err, domain.ErrInvalidInput):
		return "invalid_argument", err.Error()
	case errors.Is(err, domain.ErrNotFound):
		return "not_found", err.Error()
	case errors.Is(err, domain.ErrConflict):
		return "conflict", err.Error()
	default:
		return "internal_error", err.Error()
	}
}

// ActorFromPrincipal converts an authenticated *auth.Principal into a service.Actor
// for services that take an explicit Actor (AdvisoryService, VulnerabilityService triage).
func ActorFromPrincipal(p *auth.Principal) service.Actor {
	if p == nil {
		return service.Actor{}
	}
	return service.Actor{
		UserID:   p.UserID,
		Username: p.Username,
		Type:     p.ActorType,
		OrgRole:  p.OrgRole,
		TokenID:  p.TokenID,
		Scopes:   append([]string(nil), p.Scopes...),
		IsToken:  p.IsAgent(),
	}
}

func detectInitializeInRaw(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '[' {
		var reqs []JSONRPCRequest
		if err := json.Unmarshal(trimmed, &reqs); err != nil {
			return false
		}
		for _, r := range reqs {
			if strings.TrimSpace(r.Method) == "initialize" {
				return true
			}
		}
		return false
	}
	var req JSONRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return false
	}
	return strings.TrimSpace(req.Method) == "initialize"
}

func (s *Server) createSession(userID uuid.UUID) string {
	id := uuid.NewString()
	now := time.Now().UTC()
	s.sessionMu.Lock()
	s.sessions[id] = &sessionState{
		id:         id,
		userID:     userID,
		createdAt:  now,
		lastSeenAt: now,
	}
	s.sessionMu.Unlock()
	return id
}

func (s *Server) checkAndTouchSession(id string) (exists bool, closed bool) {
	if strings.TrimSpace(id) == "" {
		return true, false
	}
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	st, ok := s.sessions[id]
	if !ok {
		return false, false
	}
	if st.closed {
		return true, true
	}
	st.lastSeenAt = time.Now().UTC()
	return true, false
}

func (s *Server) closeSession(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return true
	}
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	st, ok := s.sessions[id]
	if !ok {
		return false
	}
	if st.closed {
		return false
	}
	st.closed = true
	return true
}
