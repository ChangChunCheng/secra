package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
)

const maxHTTPBodyBytes = 4 << 20 // 4 MiB

// HTTPHandler returns a standards-compliant MCP 2025-03-26 Streamable HTTP handler
// intended to be mounted at /mcp.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(HeaderProtocolVersion, ProtocolVersion)

	principal, ok := s.authenticateHTTP(w, r)
	if !ok {
		return
	}
	authCtx := auth.WithPrincipal(r.Context(), principal)

	switch r.Method {
	case http.MethodPost:
		s.handleHTTPPost(w, r.WithContext(authCtx), principal)

	case http.MethodDelete:
		s.handleHTTPDelete(w, r)

	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		writeHTTPJSONRPCError(w, http.StatusMethodNotAllowed, CodeInvalidRequest, "GET SSE stream is not offered; use POST /mcp for JSON-RPC requests")

	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeHTTPJSONRPCError(w, http.StatusMethodNotAllowed, CodeInvalidRequest, fmt.Sprintf("HTTP method %s not allowed", r.Method))
	}
}

func (s *Server) authenticateHTTP(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	if s.authenticator != nil {
		authHeader := r.Header.Get("Authorization")
		if strings.TrimSpace(authHeader) == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="secra-mcp"`)
			writeHTTPJSONRPCError(w, http.StatusUnauthorized, CodeUnauthorized, "missing Authorization Bearer token")
			return nil, false
		}
		principal, err := s.authenticator.AuthenticateBearer(r.Context(), authHeader)
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="secra-mcp"`)
				writeHTTPJSONRPCError(w, http.StatusUnauthorized, CodeUnauthorized, err.Error())
				return nil, false
			}
			writeHTTPJSONRPCError(w, http.StatusInternalServerError, CodeInternalError, "authentication failed")
			return nil, false
		}
		return principal, true
	}

	if p, ok := auth.PrincipalFromContext(r.Context()); ok {
		return p, true
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="secra-mcp"`)
	writeHTTPJSONRPCError(w, http.StatusUnauthorized, CodeUnauthorized, "authentication required")
	return nil, false
}

func (s *Server) handleHTTPPost(w http.ResponseWriter, r *http.Request, principal *auth.Principal) {
	bodyReader := http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, CodeParseError, fmt.Sprintf("failed to read request body: %v", err))
		return
	}

	isInit := detectInitializeInRaw(body)
	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	if !isInit && sessionID != "" {
		exists, closed := s.checkAndTouchSession(sessionID)
		if !exists || closed {
			writeHTTPJSONRPCError(w, http.StatusNotFound, CodeInvalidRequest, "unknown or closed MCP session")
			return
		}
	}

	respBytes, hasResponse, err := s.HandleRawMessage(r.Context(), body)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusInternalServerError, CodeInternalError, "failed to serialize MCP response")
		return
	}

	if isInit && hasResponse {
		newSessionID := s.createSession(principal.UserID)
		w.Header().Set(HeaderSessionID, newSessionID)
	} else if sessionID != "" {
		w.Header().Set(HeaderSessionID, sessionID)
	}

	if !hasResponse {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if prefersSSEOnly(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", respBytes)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
	_, _ = w.Write([]byte("\n"))
}

func (s *Server) handleHTTPDelete(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	if sessionID == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.closeSession(sessionID) {
		writeHTTPJSONRPCError(w, http.StatusNotFound, CodeInvalidRequest, "MCP session not found or already closed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func prefersSSEOnly(acceptHeader string) bool {
	accept := strings.ToLower(acceptHeader)
	if !strings.Contains(accept, "text/event-stream") {
		return false
	}
	if strings.Contains(accept, "application/json") || strings.Contains(accept, "*/*") {
		return false
	}
	return true
}

func writeHTTPJSONRPCError(w http.ResponseWriter, httpStatus int, rpcCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	resp := NewErrorResponse(nil, rpcCode, message, nil)
	_ = json.NewEncoder(w).Encode(resp)
}
