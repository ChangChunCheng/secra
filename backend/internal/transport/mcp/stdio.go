package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/auth"
)

const defaultProxyHTTPTimeout = 60 * time.Second

// ServeStdio runs the MCP JSON-RPC 2.0 Server directly over newline-delimited stdio streams.
// Protocol messages are read from in and written strictly as single-line JSON to out;
// diagnostic logs are written exclusively to errOut (typically os.Stderr).
func ServeStdio(
	ctx context.Context,
	srv *Server,
	principal *auth.Principal,
	in io.Reader,
	out io.Writer,
	errOut io.Writer,
) error {
	if srv == nil {
		return errors.New("mcp server must not be nil")
	}
	if in == nil || out == nil {
		return errors.New("stdio reader and writer must not be nil")
	}
	if errOut == nil {
		errOut = io.Discard
	}

	baseCtx := ctx
	if principal != nil {
		baseCtx = auth.WithPrincipal(ctx, principal)
	}

	reader := bufio.NewReader(in)
	for {
		if err := baseCtx.Err(); err != nil {
			return nil
		}

		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			respBytes, hasResponse, err := srv.HandleRawMessage(baseCtx, trimmed)
			if err != nil {
				_, _ = fmt.Fprintf(errOut, "secra-mcp: failed to marshal response: %v\n", err)
			} else if hasResponse {
				if err := writeJSONLine(out, respBytes); err != nil {
					return fmt.Errorf("write stdio response: %w", err)
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return fmt.Errorf("read stdio input: %w", readErr)
		}
	}
}

// ServeStdioProxy bridges newline-delimited MCP JSON-RPC 2.0 messages on stdio (in/out)
// to a remote SECRA Streamable HTTP MCP endpoint (/mcp), attaching Authorization: Bearer <token>
// and preserving Mcp-Session-Id across the session. Diagnostics go only to errOut.
func ServeStdioProxy(
	ctx context.Context,
	endpointURL string,
	rawToken string,
	httpClient *http.Client,
	in io.Reader,
	out io.Writer,
	errOut io.Writer,
) error {
	endpointURL = strings.TrimSpace(endpointURL)
	if endpointURL == "" {
		return errors.New("remote MCP endpoint URL is required")
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return errors.New("scoped API token is required")
	}
	if in == nil || out == nil {
		return errors.New("stdio reader and writer must not be nil")
	}
	if errOut == nil {
		errOut = io.Discard
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultProxyHTTPTimeout}
	}

	reader := bufio.NewReader(in)
	var sessionID string

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			nextSessionID, payloads, proxyErr := forwardMCPHTTP(ctx, httpClient, endpointURL, rawToken, sessionID, trimmed)
			if nextSessionID != "" {
				sessionID = nextSessionID
			}
			if proxyErr != nil {
				_, _ = fmt.Fprintf(errOut, "secra-mcp proxy error: %v\n", proxyErr)
				if reqID, isNotif := extractRequestID(trimmed); !isNotif {
					errResp := NewErrorResponse(reqID, CodeInternalError, proxyErr.Error(), nil)
					if rawErr, mErr := json.Marshal(errResp); mErr == nil {
						if wErr := writeJSONLine(out, rawErr); wErr != nil {
							return fmt.Errorf("write stdio error response: %w", wErr)
						}
					}
				}
			} else {
				for _, payload := range payloads {
					if err := writeJSONLine(out, payload); err != nil {
						return fmt.Errorf("write stdio response: %w", err)
					}
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if sessionID != "" {
					closeRemoteMCPSession(httpClient, endpointURL, rawToken, sessionID)
				}
				return nil
			}
			return fmt.Errorf("read stdio input: %w", readErr)
		}
	}
}

func forwardMCPHTTP(
	ctx context.Context,
	client *http.Client,
	endpointURL string,
	rawToken string,
	sessionID string,
	payload []byte,
) (string, [][]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(payload))
	if err != nil {
		return sessionID, nil, fmt.Errorf("build HTTP request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
	if sessionID != "" {
		req.Header.Set(HeaderSessionID, sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return sessionID, nil, fmt.Errorf("POST %s: %w", endpointURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if sid := strings.TrimSpace(resp.Header.Get(HeaderSessionID)); sid != "" {
		sessionID = sid
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, resp.Body)
		return sessionID, nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return sessionID, nil, fmt.Errorf("read response from %s: %w", endpointURL, err)
	}

	trimmedBody := bytes.TrimSpace(body)
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))

	if resp.StatusCode >= 400 {
		// If the remote server already returned a JSON-RPC error object, preserve its code/message
		// while correlating the original request ID when possible.
		if len(trimmedBody) > 0 && json.Valid(trimmedBody) {
			var rpcErrResp JSONRPCResponse
			if err := json.Unmarshal(trimmedBody, &rpcErrResp); err == nil && rpcErrResp.Error != nil {
				if reqID, isNotif := extractRequestID(payload); !isNotif && len(reqID) > 0 {
					rpcErrResp.ID = normalizeResponseID(reqID)
				}
				if encoded, mErr := json.Marshal(&rpcErrResp); mErr == nil {
					return sessionID, [][]byte{encoded}, nil
				}
			}
		}
		return sessionID, nil, fmt.Errorf("remote MCP server returned HTTP %d: %s", resp.StatusCode, string(trimmedBody))
	}

	if strings.Contains(contentType, "text/event-stream") {
		return sessionID, extractSSEDataMessages(body), nil
	}

	if len(trimmedBody) == 0 {
		return sessionID, nil, nil
	}
	return sessionID, [][]byte{trimmedBody}, nil
}

func closeRemoteMCPSession(client *http.Client, endpointURL, rawToken, sessionID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpointURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set(HeaderSessionID, sessionID)
	resp, err := client.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func extractSSEDataMessages(raw []byte) [][]byte {
	var messages [][]byte
	var dataBuf bytes.Buffer

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), maxHTTPBodyBytes)
	flush := func() {
		if dataBuf.Len() > 0 {
			msg := bytes.TrimSpace(dataBuf.Bytes())
			if len(msg) > 0 {
				cp := make([]byte, len(msg))
				copy(cp, msg)
				messages = append(messages, cp)
			}
			dataBuf.Reset()
		}
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	return messages
}

func extractRequestID(raw []byte) (json.RawMessage, bool) {
	var req JSONRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, false
	}
	if req.IsNotification() {
		return nil, true
	}
	return req.ID, false
}

func writeJSONLine(w io.Writer, payload []byte) error {
	// Ensure compact single-line JSON for newline-delimited stdio framing.
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		compact.Reset()
		compact.Write(bytes.ReplaceAll(bytes.TrimSpace(payload), []byte("\n"), []byte(" ")))
	}
	compact.WriteByte('\n')
	_, err := w.Write(compact.Bytes())
	return err
}
