package channels_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

func sampleAlertPayload() channels.AlertPayload {
	score := 9.8
	ts := time.Date(2026, 4, 15, 10, 30, 0, 0, time.UTC)
	return channels.AlertPayload{
		DeliveryID:  "deliv-001",
		TeamID:      "team-uuid-1",
		TeamName:    "Platform Security",
		RuleID:      "rule-uuid-1",
		RuleName:    "Critical Exposed Assets",
		IsDigest:    false,
		IsTest:      false,
		GeneratedAt: ts,
		Items: []channels.AlertItem{
			{
				CVEID:           "CVE-2026-9999",
				ExternalID:      "FG-IR-26-999",
				Title:           "FortiOS SSL-VPN Heap Buffer Overflow <script>alert(1)</script>",
				Severity:        domain.SeverityCritical,
				CVSSScore:       &score,
				IsKEV:           true,
				Region:          "US, TW",
				SourceSlug:      "fortinet",
				MatchConfidence: domain.MatchConfidenceConfirmedAffected,
				AssetNames:      []string{"Edge-FW-01 (7.2.4)", "Branch-FW-02 (7.2.5)"},
				Summary:         "Remote unauthenticated code execution in SSL-VPN daemon.",
				Remediation:     "Upgrade immediately to FortiOS 7.2.7 or later.",
				FixedVersion:    "7.2.7",
				LinkURL:         "https://secra.example.com/vulnerabilities/CVE-2026-9999",
				Timestamp:       ts,
			},
		},
	}
}

func TestRegistryContainsAllFiveChannels(t *testing.T) {
	reg := channels.NewRegistry(nil)
	for _, ct := range []domain.ChannelType{
		domain.ChannelTypeEmail,
		domain.ChannelTypeSlack,
		domain.ChannelTypeTeams,
		domain.ChannelTypeDiscord,
		domain.ChannelTypeWebhook,
	} {
		n, err := reg.Get(ct)
		require.NoError(t, err)
		assert.Equal(t, ct, n.Type())
	}

	_, err := reg.Get(domain.ChannelType("pagerduty"))
	assert.ErrorIs(t, err, domain.ErrInvalidInput)
}

func TestSlackNotifierBlockKit(t *testing.T) {
	var (
		receivedCT   string
		receivedBody map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedCT = r.Header.Get("Content-Type")
		require.NoError(t, json.NewDecoder(r.Body).Decode(&receivedBody))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	notifier := channels.NewSlackNotifier(srv.Client())
	err := notifier.Send(context.Background(), map[string]any{
		"webhook_url": srv.URL,
		"channel":     "#sec-alerts",
	}, sampleAlertPayload())
	require.NoError(t, err)

	assert.Equal(t, "application/json", receivedCT)
	assert.Equal(t, "#sec-alerts", receivedBody["channel"])
	assert.Contains(t, receivedBody["text"], "CVE-2026-9999")

	blocks, ok := receivedBody["blocks"].([]any)
	require.True(t, ok)
	require.GreaterOrEqual(t, len(blocks), 5)

	header := blocks[0].(map[string]any)
	assert.Equal(t, "header", header["type"])

	rawJSON, err := json.Marshal(blocks)
	require.NoError(t, err)
	text := string(rawJSON)
	assert.Contains(t, text, "Platform Security")
	assert.Contains(t, text, "Edge-FW-01 (7.2.4)")
	assert.Contains(t, text, "YES (Active Exploitation)")
	assert.Contains(t, text, `"type":"actions"`)
	assert.Contains(t, text, "https://secra.example.com/vulnerabilities/CVE-2026-9999")
}

func TestTeamsNotifierAdaptiveCard(t *testing.T) {
	var receivedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&receivedBody))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	notifier := channels.NewTeamsNotifier(srv.Client())
	err := notifier.Send(context.Background(), map[string]any{
		"webhook_url": srv.URL,
	}, sampleAlertPayload())
	require.NoError(t, err)

	assert.Equal(t, "message", receivedBody["type"])
	attachments, ok := receivedBody["attachments"].([]any)
	require.True(t, ok)
	require.Len(t, attachments, 1)

	att := attachments[0].(map[string]any)
	assert.Equal(t, "application/vnd.microsoft.card.adaptive", att["contentType"])

	content := att["content"].(map[string]any)
	assert.Equal(t, "AdaptiveCard", content["type"])
	assert.Equal(t, "1.4", content["version"])

	rawJSON, err := json.Marshal(content)
	require.NoError(t, err)
	text := string(rawJSON)
	assert.Contains(t, text, `"style":"attention"`)
	assert.Contains(t, text, `"type":"FactSet"`)
	assert.Contains(t, text, "Edge-FW-01 (7.2.4)")
	assert.Contains(t, text, `"type":"Action.OpenUrl"`)
	assert.Contains(t, text, "https://secra.example.com/vulnerabilities/CVE-2026-9999")
}

func TestDiscordNotifierRichEmbeds(t *testing.T) {
	var receivedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&receivedBody))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	notifier := channels.NewDiscordNotifier(srv.Client())
	err := notifier.Send(context.Background(), map[string]any{
		"webhook_url": srv.URL,
		"username":    "SECRA Bot",
	}, sampleAlertPayload())
	require.NoError(t, err)

	assert.Equal(t, "SECRA Bot", receivedBody["username"])
	embeds, ok := receivedBody["embeds"].([]any)
	require.True(t, ok)
	require.Len(t, embeds, 1)

	embed := embeds[0].(map[string]any)
	assert.Equal(t, float64(0xDC2626), embed["color"])
	assert.Contains(t, embed["title"], "CVE-2026-9999")
	assert.Equal(t, "https://secra.example.com/vulnerabilities/CVE-2026-9999", embed["url"])
	assert.NotEmpty(t, embed["timestamp"])

	footer := embed["footer"].(map[string]any)
	assert.Contains(t, footer["text"], "Platform Security")

	rawFields, err := json.Marshal(embed["fields"])
	require.NoError(t, err)
	assert.Contains(t, string(rawFields), "CVE-2026-9999")
	assert.Contains(t, string(rawFields), "Yes (CISA KEV)")
	assert.Contains(t, string(rawFields), "Edge-FW-01 (7.2.4)")

	// Also verify empty-items test notification emits a clean test embed.
	err = notifier.Send(context.Background(), map[string]any{
		"webhook_url": srv.URL,
	}, channels.AlertPayload{
		IsTest:      true,
		TeamName:    "SOC",
		Message:     "Ping test",
		GeneratedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	embeds = receivedBody["embeds"].([]any)
	require.Len(t, embeds, 1)
	assert.Equal(t, "Ping test", embeds[0].(map[string]any)["description"])
}

func TestWebhookNotifierHMACAndHeaders(t *testing.T) {
	const secret = "whsec_super_secret_key_2026"

	var (
		receivedHeaders http.Header
		receivedRawBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		var err error
		receivedRawBody, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	notifier := channels.NewWebhookNotifier(srv.Client())
	payload := sampleAlertPayload()
	err := notifier.Send(context.Background(), map[string]any{
		"url":    srv.URL,
		"secret": secret,
		"headers": map[string]any{
			"X-Custom-Tenant":   "corp-sec",
			"X-SECRA-Signature": "spoofed-should-be-ignored",
		},
	}, payload)
	require.NoError(t, err)

	assert.Equal(t, "application/json", receivedHeaders.Get("Content-Type"))
	assert.Equal(t, "alert.triggered", receivedHeaders.Get(channels.HeaderSECRAEvent))
	assert.Equal(t, "deliv-001", receivedHeaders.Get(channels.HeaderSECRADeliveryID))
	assert.Equal(t, "corp-sec", receivedHeaders.Get("X-Custom-Tenant"))

	sig := receivedHeaders.Get(channels.HeaderSECRASignature)
	require.True(t, strings.HasPrefix(sig, "sha256="))
	assert.True(t, channels.VerifyWebhookSignature(secret, receivedRawBody, sig))

	// Tampered body, wrong secret, and malformed signature must fail verification.
	assert.False(t, channels.VerifyWebhookSignature(secret, append(receivedRawBody, ' '), sig))
	assert.False(t, channels.VerifyWebhookSignature("wrong-secret", receivedRawBody, sig))
	assert.False(t, channels.VerifyWebhookSignature(secret, receivedRawBody, "md5=deadbeef"))
	assert.False(t, channels.VerifyWebhookSignature("", receivedRawBody, sig))

	var bodyMap map[string]any
	require.NoError(t, json.Unmarshal(receivedRawBody, &bodyMap))
	assert.Equal(t, "alert.triggered", bodyMap["event"])
	assert.Equal(t, float64(1), bodyMap["item_count"])

	// Digest event header check.
	payload.IsDigest = true
	require.NoError(t, notifier.Send(context.Background(), map[string]any{"url": srv.URL}, payload))
	assert.Equal(t, "alert.digest", receivedHeaders.Get(channels.HeaderSECRAEvent))
	assert.Empty(t, receivedHeaders.Get(channels.HeaderSECRASignature))

	// Test event header check.
	payload.IsDigest = false
	payload.IsTest = true
	require.NoError(t, notifier.Send(context.Background(), map[string]any{"url": srv.URL}, payload))
	assert.Equal(t, "alert.test", receivedHeaders.Get(channels.HeaderSECRAEvent))
}

func TestWebhookHTTPFailureReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	notifier := channels.NewWebhookNotifier(srv.Client())
	err := notifier.Send(context.Background(), map[string]any{"url": srv.URL}, sampleAlertPayload())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 503")
	assert.Contains(t, err.Error(), "upstream unavailable")
}

// --- Local mock TCP SMTP server supporting NONE & STARTTLS ---

type mockSMTPMessage struct {
	From     string
	To       []string
	Data     string
	UsedTLS  bool
	UsedAuth bool
}

type mockSMTPServer struct {
	addr     string
	host     string
	port     int
	listener net.Listener
	tlsCfg   *tls.Config
	mu       sync.Mutex
	messages []mockSMTPMessage
}

func startMockSMTPServer(t *testing.T, enableStartTLS bool) *mockSMTPServer {
	t.Helper()

	var tlsCfg *tls.Config
	if enableStartTLS {
		cert := generateSelfSignedCert(t)
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	s := &mockSMTPServer{
		addr:     ln.Addr().String(),
		host:     host,
		port:     port,
		listener: ln,
		tlsCfg:   tlsCfg,
	}

	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockSMTPServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 mock-smtp.local ESMTP Ready")

	var msg mockSMTPMessage
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			writeLine("250-mock-smtp.local")
			if s.tlsCfg != nil && !msg.UsedTLS {
				writeLine("250-STARTTLS")
			}
			writeLine("250 AUTH PLAIN")
		case upper == "STARTTLS":
			if s.tlsCfg == nil {
				writeLine("454 TLS not available")
				continue
			}
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			msg.UsedTLS = true
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			msg.UsedAuth = true
			writeLine("235 Authentication succeeded")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			msg.From = strings.TrimSpace(line[len("MAIL FROM:"):])
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			msg.To = append(msg.To, strings.TrimSpace(line[len("RCPT TO:"):]))
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var data strings.Builder
			for {
				dline, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dline == ".\r\n" || dline == ".\n" {
					break
				}
				data.WriteString(dline)
			}
			msg.Data = data.String()
			s.mu.Lock()
			s.messages = append(s.messages, msg)
			s.mu.Unlock()
			writeLine("250 Queued")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

func (s *mockSMTPServer) Messages() []mockSMTPMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]mockSMTPMessage, len(s.messages))
	copy(cp, s.messages)
	return cp
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestEmailNotifierPlaintextAndEnvFallback(t *testing.T) {
	srv := startMockSMTPServer(t, false)

	t.Setenv("SMTP_HOST", srv.host)
	t.Setenv("SMTP_PORT", strconv.Itoa(srv.port))
	t.Setenv("SMTP_FROM", "alerts@secra.local")
	t.Setenv("SMTP_TLS_MODE", "none")

	notifier := channels.NewEmailNotifier()
	// Omit host/port/from in channel config to verify SMTP_* env defaults are honored!
	err := notifier.Send(context.Background(), map[string]any{
		"to":       []string{"soc@example.com", "lead@example.com"},
		"username": "smtp-user",
		"password": "smtp-password",
	}, sampleAlertPayload())
	require.NoError(t, err)

	msgs := srv.Messages()
	require.Len(t, msgs, 1)
	m := msgs[0]
	assert.False(t, m.UsedTLS)
	assert.True(t, m.UsedAuth)
	assert.Contains(t, m.From, "alerts@secra.local")
	assert.Len(t, m.To, 2)

	// Verify MIME multipart text/plain + text/html + XSS escaping.
	assert.Contains(t, m.Data, "Subject: [SECRA] [CRITICAL] [KEV] CVE-2026-9999")
	assert.Contains(t, m.Data, "Content-Type: multipart/alternative;")
	assert.Contains(t, m.Data, `Content-Type: text/plain; charset="UTF-8"`)
	assert.Contains(t, m.Data, `Content-Type: text/html; charset="UTF-8"`)
	assert.Contains(t, m.Data, "Edge-FW-01 (7.2.4)")
	assert.Contains(t, m.Data, "&lt;script&gt;alert(1)&lt;/script&gt;")
}

func TestEmailNotifierSTARTTLS(t *testing.T) {
	srv := startMockSMTPServer(t, true)

	notifier := channels.NewEmailNotifier()
	err := notifier.Send(context.Background(), map[string]any{
		"host":                 srv.host,
		"port":                 srv.port,
		"from":                 "secra@corp.local",
		"to":                   "team-sec@corp.local",
		"username":             "mailer",
		"password":             "secret-pass",
		"tls_mode":             "starttls",
		"insecure_skip_verify": true,
	}, sampleAlertPayload())
	require.NoError(t, err)

	msgs := srv.Messages()
	require.Len(t, msgs, 1)
	assert.True(t, msgs[0].UsedTLS, "expected SMTP session to upgrade via STARTTLS")
	assert.True(t, msgs[0].UsedAuth, "expected SMTP PLAIN auth after STARTTLS")
	assert.Contains(t, msgs[0].Data, "CVE-2026-9999")
	assert.Contains(t, msgs[0].Data, "CISA KEV")
}

func TestChannelConfigValidation(t *testing.T) {
	assert.ErrorIs(t, channels.ValidateConfig(domain.ChannelTypeEmail, map[string]any{}), domain.ErrInvalidInput)
	assert.NoError(t, channels.ValidateConfig(domain.ChannelTypeEmail, map[string]any{"to": []string{"a@b.com"}}))

	assert.ErrorIs(t, channels.ValidateConfig(domain.ChannelTypeSlack, map[string]any{"webhook_url": "ftp://bad"}), domain.ErrInvalidInput)
	assert.NoError(t, channels.ValidateConfig(domain.ChannelTypeSlack, map[string]any{"webhook_url": "https://hooks.slack.com/services/T/B/X"}))

	assert.ErrorIs(t, channels.ValidateConfig(domain.ChannelTypeTeams, map[string]any{}), domain.ErrInvalidInput)
	assert.ErrorIs(t, channels.ValidateConfig(domain.ChannelTypeDiscord, map[string]any{"webhook_url": "not-a-url"}), domain.ErrInvalidInput)
	assert.ErrorIs(t, channels.ValidateConfig(domain.ChannelTypeWebhook, map[string]any{"url": ""}), domain.ErrInvalidInput)
	assert.NoError(t, channels.ValidateConfig(domain.ChannelTypeWebhook, map[string]any{"url": fmt.Sprintf("https://example.com/hook")}))
}
