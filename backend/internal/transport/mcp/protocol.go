package mcp

import (
	"bytes"
	"encoding/json"
)

const (
	// JSONRPCVersion is the wire protocol version mandated by MCP.
	JSONRPCVersion = "2.0"

	// ProtocolVersion is the MCP 2025-03-26 Streamable HTTP + stdio specification version.
	ProtocolVersion = "2025-03-26"

	// ServerName identifies the embedded SECRA native MCP server.
	ServerName = "secra-mcp"

	// HeaderSessionID is the standard MCP Streamable HTTP session correlation header.
	HeaderSessionID = "Mcp-Session-Id"

	// HeaderProtocolVersion is the MCP protocol version negotiation header.
	HeaderProtocolVersion = "MCP-Protocol-Version"
)

// Standard JSON-RPC 2.0 and SECRA MCP error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	CodeUnauthorized = -32001
	CodeForbidden    = -32003
)

// JSONRPCRequest represents an incoming JSON-RPC 2.0 request or notification.
type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// IsNotification reports whether the request omits an id field (JSON-RPC 2.0 notification).
func (r *JSONRPCRequest) IsNotification() bool {
	return len(bytes.TrimSpace(r.ID)) == 0
}

// JSONRPCResponse represents an outgoing JSON-RPC 2.0 response.
type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

// JSONRPCError represents a structured JSON-RPC 2.0 error object.
type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// NewResultResponse builds a JSON-RPC 2.0 success response preserving the caller's request id.
func NewResultResponse(id json.RawMessage, result any) *JSONRPCResponse {
	return &JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Result:  result,
	}
}

// NewErrorResponse builds a JSON-RPC 2.0 error response preserving the caller's request id.
func NewErrorResponse(id json.RawMessage, code int, message string, data any) *JSONRPCResponse {
	return &JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Error: &JSONRPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}

func normalizeResponseID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	cp := make(json.RawMessage, len(trimmed))
	copy(cp, trimmed)
	return cp
}

// InitializeParams captures the MCP `initialize` request payload.
type InitializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities,omitempty"`
	ClientInfo      *ClientInfo    `json:"clientInfo,omitempty"`
}

// ClientInfo describes the connecting MCP client / LLM Agent host.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// InitializeResult is returned by the MCP `initialize` handshake.
type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ServerInfo         `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
}

// ServerCapabilities advertises the MCP primitives supported by SECRA.
type ServerCapabilities struct {
	Tools *ToolsCapability `json:"tools,omitempty"`
}

// ToolsCapability advertises tool listing and invocation support.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

// ServerInfo identifies the SECRA MCP server implementation and build version.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ToolDefinition describes a single MCP tool and its JSON Schema input contract.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolsListResult is the MCP `tools/list` response payload.
type ToolsListResult struct {
	Tools []ToolDefinition `json:"tools"`
}

// CallToolParams is the MCP `tools/call` request payload.
type CallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ContentBlock represents an MCP tool result content element.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallToolResult is the MCP `tools/call` response payload.
type CallToolResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

// NewJSONToolResult serializes payload as formatted JSON inside an MCP text content block.
func NewJSONToolResult(payload any, isError bool) (*CallToolResult, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &CallToolResult{
		Content: []ContentBlock{
			{
				Type: "text",
				Text: string(raw),
			},
		},
		IsError: isError,
	}, nil
}
