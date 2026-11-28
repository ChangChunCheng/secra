package channels

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const defaultSMTPTimeout = 15 * time.Second

// EmailNotifier delivers multipart text/plain + text/html summary emails via SMTP
// supporting STARTTLS, implicit SSL/TLS, and plaintext (NONE) relays.
type EmailNotifier struct {
	dialTimeout time.Duration
}

// NewEmailNotifier constructs an SMTP Email Notifier.
func NewEmailNotifier() *EmailNotifier {
	return &EmailNotifier{
		dialTimeout: defaultSMTPTimeout,
	}
}

func (n *EmailNotifier) Type() domain.ChannelType {
	return domain.ChannelTypeEmail
}

type smtpSettings struct {
	Host               string
	Port               int
	Username           string
	Password           string
	From               string
	To                 []string
	CC                 []string
	TLSMode            string // "starttls" | "ssl" | "none"
	InsecureSkipVerify bool
	SubjectPrefix      string
}

func resolveSMTPSettings(cfg map[string]any) (smtpSettings, error) {
	host := configString(cfg, "host", "smtp_host")
	if host == "" {
		host = strings.TrimSpace(os.Getenv("SMTP_HOST"))
	}

	tlsMode := strings.ToLower(configString(cfg, "tls_mode", "security", "encryption"))
	if tlsMode == "" {
		tlsMode = strings.ToLower(strings.TrimSpace(os.Getenv("SMTP_TLS_MODE")))
	}
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	switch tlsMode {
	case "starttls", "tls":
		tlsMode = "starttls"
	case "ssl", "smtps":
		tlsMode = "ssl"
	case "none", "plain":
		tlsMode = "none"
	default:
		return smtpSettings{}, fmt.Errorf("%w: unsupported smtp tls_mode %q (expected starttls, ssl, or none)", domain.ErrInvalidInput, tlsMode)
	}

	port, hasPort := configInt(cfg, "port", "smtp_port")
	if !hasPort || port <= 0 {
		if envPort := strings.TrimSpace(os.Getenv("SMTP_PORT")); envPort != "" {
			if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
				port = p
				hasPort = true
			}
		}
	}
	if !hasPort || port <= 0 {
		switch tlsMode {
		case "ssl":
			port = 465
		case "none":
			port = 25
		default:
			port = 587
		}
	}

	username := configString(cfg, "username", "smtp_username", "user")
	if username == "" {
		username = firstNonEmpty(os.Getenv("SMTP_USERNAME"), os.Getenv("SMTP_USER"))
	}

	password := configString(cfg, "password", "smtp_password", "pass")
	if password == "" {
		password = firstNonEmpty(os.Getenv("SMTP_PASSWORD"), os.Getenv("SMTP_PASS"))
	}

	from := configString(cfg, "from", "smtp_from", "sender")
	if from == "" {
		from = strings.TrimSpace(os.Getenv("SMTP_FROM"))
	}
	if from == "" && strings.Contains(username, "@") {
		from = username
	}

	to := configStringSlice(cfg, "to", "recipients")
	cc := configStringSlice(cfg, "cc")
	insecure, _ := configBool(cfg, "insecure_skip_verify")
	prefix := firstNonEmpty(configString(cfg, "subject_prefix"), "[SECRA]")

	return smtpSettings{
		Host:               host,
		Port:               port,
		Username:           username,
		Password:           password,
		From:               from,
		To:                 to,
		CC:                 cc,
		TLSMode:            tlsMode,
		InsecureSkipVerify: insecure,
		SubjectPrefix:      prefix,
	}, nil
}

func (n *EmailNotifier) ValidateConfig(cfg map[string]any) error {
	s, err := resolveSMTPSettings(cfg)
	if err != nil {
		return err
	}
	if len(s.To) == 0 {
		return fmt.Errorf("%w: email channel requires at least one recipient in 'to'", domain.ErrInvalidInput)
	}
	for _, addr := range append(append([]string(nil), s.To...), s.CC...) {
		if !strings.Contains(addr, "@") || strings.ContainsAny(addr, "\r\n") {
			return fmt.Errorf("%w: invalid email recipient %q", domain.ErrInvalidInput, addr)
		}
	}
	if s.From != "" && (!strings.Contains(s.From, "@") || strings.ContainsAny(s.From, "\r\n")) {
		return fmt.Errorf("%w: invalid email sender %q", domain.ErrInvalidInput, s.From)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("%w: invalid smtp port %d", domain.ErrInvalidInput, s.Port)
	}
	return nil
}

func (n *EmailNotifier) Send(ctx context.Context, cfg map[string]any, payload AlertPayload) error {
	if err := n.ValidateConfig(cfg); err != nil {
		return err
	}
	s, err := resolveSMTPSettings(cfg)
	if err != nil {
		return err
	}
	if s.Host == "" {
		return fmt.Errorf("%w: smtp host is required (configure channel 'host' or SMTP_HOST env)", domain.ErrInvalidInput)
	}
	if s.From == "" {
		s.From = "secra@localhost"
	}

	msgBytes, err := buildMultipartEmail(s, payload)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	tlsCfg := &tls.Config{
		ServerName:         s.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.InsecureSkipVerify, //nolint:gosec // Explicitly opt-in for internal/self-signed enterprise SMTP relays.
	}

	dialer := &net.Dialer{Timeout: n.dialTimeout}
	var conn net.Conn
	if s.TLSMode == "ssl" {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(n.dialTimeout))
	}

	client, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client init: %w", err)
	}
	defer func() { _ = client.Close() }()

	if s.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp STARTTLS: %w", err)
			}
		} else {
			return errors.New("smtp server does not support STARTTLS (set tls_mode to 'none' or 'ssl')")
		}
	}

	if s.Username != "" {
		var auth smtp.Auth
		if s.TLSMode == "none" {
			auth = &insecurePlainAuth{username: s.Username, password: s.Password}
		} else {
			auth = smtp.PlainAuth("", s.Username, s.Password, s.Host)
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(s.From); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	allRecipients := append(append([]string(nil), s.To...), s.CC...)
	for _, rcpt := range allRecipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO %s: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := wc.Write(msgBytes); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write message: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}

	if err := client.Quit(); err != nil {
		// Some relays close immediately after DATA; ignore benign quit EOF.
		if !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("smtp QUIT: %w", err)
		}
	}
	return nil
}

// insecurePlainAuth allows SMTP PLAIN authentication over internal relays configured
// explicitly with tls_mode = "none" (where stdlib smtp.PlainAuth refuses non-localhost).
type insecurePlainAuth struct {
	username string
	password string
}

func (a *insecurePlainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *insecurePlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected SMTP PLAIN challenge")
	}
	return nil, nil
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func randomBoundary() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("secra-boundary-%d", time.Now().UnixNano())
	}
	return "secra-" + hex.EncodeToString(b[:])
}

func buildMultipartEmail(s smtpSettings, payload AlertPayload) ([]byte, error) {
	boundary := randomBoundary()
	headline := payloadHeadline(payload)
	subject := headline
	if s.SubjectPrefix != "" && !strings.HasPrefix(subject, s.SubjectPrefix) {
		subject = s.SubjectPrefix + " " + subject
	}

	plainBody := renderEmailPlainText(payload)
	htmlBody := renderEmailHTML(payload)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", sanitizeHeaderValue(s.From))
	fmt.Fprintf(&buf, "To: %s\r\n", sanitizeHeaderValue(strings.Join(s.To, ", ")))
	if len(s.CC) > 0 {
		fmt.Fprintf(&buf, "Cc: %s\r\n", sanitizeHeaderValue(strings.Join(s.CC, ", ")))
	}
	fmt.Fprintf(&buf, "Subject: %s\r\n", sanitizeHeaderValue(subject))
	fmt.Fprintf(&buf, "Date: %s\r\n", formatTimestamp(payload.GeneratedAt).Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	fmt.Fprintf(&buf, "\r\n")

	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	fmt.Fprintf(&buf, "Content-Type: text/plain; charset=\"UTF-8\"\r\n")
	fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	buf.WriteString(plainBody)
	buf.WriteString("\r\n")

	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	fmt.Fprintf(&buf, "Content-Type: text/html; charset=\"UTF-8\"\r\n")
	fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	buf.WriteString(htmlBody)
	buf.WriteString("\r\n")

	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	return buf.Bytes(), nil
}

func renderEmailPlainText(payload AlertPayload) string {
	var b strings.Builder
	b.WriteString(payloadHeadline(payload))
	b.WriteString("\n")
	b.WriteString(strings.Repeat("=", 64))
	b.WriteString("\n")
	fmt.Fprintf(&b, "Team: %s\n", firstNonEmpty(payload.TeamName, payload.TeamID, "N/A"))
	if payload.RuleName != "" {
		fmt.Fprintf(&b, "Alert Rule: %s\n", payload.RuleName)
	}
	fmt.Fprintf(&b, "Generated At: %s\n", formatTimestamp(payload.GeneratedAt).Format(time.RFC3339))
	if msg := strings.TrimSpace(payload.Message); msg != "" {
		fmt.Fprintf(&b, "\n%s\n", msg)
	}
	b.WriteString("\n")

	for i, item := range payload.Items {
		id := itemIdentifier(item)
		if id != "" {
			fmt.Fprintf(&b, "%d. [%s] %s - %s\n", i+1, effectiveSeverity(item.Severity), id, item.Title)
		} else {
			fmt.Fprintf(&b, "%d. [%s] %s\n", i+1, effectiveSeverity(item.Severity), item.Title)
		}
		fmt.Fprintf(&b, "   CVSS: %s | KEV: %t | Region: %s | Source: %s\n",
			formatCVSS(item.CVSSScore),
			item.IsKEV,
			firstNonEmpty(item.Region, "GLOBAL"),
			firstNonEmpty(item.SourceSlug, "unknown"),
		)
		if len(item.AssetNames) > 0 {
			fmt.Fprintf(&b, "   Matched Assets (%s): %s\n", firstNonEmpty(string(item.MatchConfidence), "matched"), strings.Join(item.AssetNames, ", "))
		}
		if item.FixedVersion != "" {
			fmt.Fprintf(&b, "   Fixed Version: %s\n", item.FixedVersion)
		}
		if item.Summary != "" {
			fmt.Fprintf(&b, "   Summary: %s\n", truncateString(item.Summary, 400))
		}
		if item.Remediation != "" {
			fmt.Fprintf(&b, "   Remediation: %s\n", truncateString(item.Remediation, 300))
		}
		if item.LinkURL != "" {
			fmt.Fprintf(&b, "   Link: %s\n", item.LinkURL)
		}
		b.WriteString("\n")
	}

	b.WriteString("--\nSECRA v2 Proactive Vulnerability Intelligence\n")
	return b.String()
}

func renderEmailHTML(payload AlertPayload) string {
	headline := html.EscapeString(payloadHeadline(payload))
	highest := highestPayloadSeverity(payload)
	accent := severityHexColor(highest)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"></head>")
	b.WriteString("<body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#F8FAFC;color:#0F172A;margin:0;padding:24px;\">")
	b.WriteString("<div style=\"max-width:680px;margin:0 auto;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:8px;overflow:hidden;\">")
	fmt.Fprintf(&b, "<div style=\"background:%s;color:#FFFFFF;padding:18px 24px;\">", accent)
	fmt.Fprintf(&b, "<h2 style=\"margin:0;font-size:18px;line-height:1.4;\">%s</h2>", headline)
	fmt.Fprintf(&b, "<p style=\"margin:6px 0 0;font-size:13px;opacity:0.92;\">Team: %s", html.EscapeString(firstNonEmpty(payload.TeamName, payload.TeamID, "N/A")))
	if payload.RuleName != "" {
		fmt.Fprintf(&b, " &bull; Rule: %s", html.EscapeString(payload.RuleName))
	}
	fmt.Fprintf(&b, " &bull; %s</p></div>", html.EscapeString(formatTimestamp(payload.GeneratedAt).Format(time.RFC3339)))

	b.WriteString("<div style=\"padding:20px 24px;\">")
	if msg := strings.TrimSpace(payload.Message); msg != "" {
		fmt.Fprintf(&b, "<p style=\"margin:0 0 16px;font-size:14px;line-height:1.5;\">%s</p>", html.EscapeString(msg))
	}

	for _, item := range payload.Items {
		sev := effectiveSeverity(item.Severity)
		color := severityHexColor(sev)
		id := itemIdentifier(item)

		b.WriteString("<div style=\"border:1px solid #E2E8F0;border-left:4px solid " + color + ";border-radius:6px;padding:14px 16px;margin-bottom:14px;\">")
		b.WriteString("<div style=\"margin-bottom:6px;\">")
		fmt.Fprintf(&b, "<span style=\"display:inline-block;background:%s;color:#FFFFFF;font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;margin-right:6px;\">%s</span>", color, html.EscapeString(string(sev)))
		if item.IsKEV {
			b.WriteString("<span style=\"display:inline-block;background:#991B1B;color:#FFFFFF;font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;margin-right:6px;\">CISA KEV</span>")
		}
		if id != "" {
			fmt.Fprintf(&b, "<strong style=\"font-size:14px;\">%s</strong> &mdash; ", html.EscapeString(id))
		}
		fmt.Fprintf(&b, "<span style=\"font-size:14px;font-weight:600;\">%s</span></div>", html.EscapeString(item.Title))

		fmt.Fprintf(&b, "<div style=\"font-size:12px;color:#475569;margin-bottom:8px;\">CVSS: %s &bull; Region: %s &bull; Source: %s",
			html.EscapeString(formatCVSS(item.CVSSScore)),
			html.EscapeString(firstNonEmpty(item.Region, "GLOBAL")),
			html.EscapeString(firstNonEmpty(item.SourceSlug, "unknown")),
		)
		if item.FixedVersion != "" {
			fmt.Fprintf(&b, " &bull; Fixed: %s", html.EscapeString(item.FixedVersion))
		}
		b.WriteString("</div>")

		if len(item.AssetNames) > 0 {
			fmt.Fprintf(&b, "<div style=\"font-size:12px;background:#FEF2F2;color:#991B1B;padding:6px 10px;border-radius:4px;margin-bottom:8px;\"><strong>Matched Assets (%s):</strong> %s</div>",
				html.EscapeString(firstNonEmpty(string(item.MatchConfidence), "matched")),
				html.EscapeString(strings.Join(item.AssetNames, ", ")),
			)
		}
		if item.Summary != "" {
			fmt.Fprintf(&b, "<p style=\"margin:0 0 8px;font-size:13px;line-height:1.5;color:#334155;\">%s</p>", html.EscapeString(truncateString(item.Summary, 400)))
		}
		if item.Remediation != "" {
			fmt.Fprintf(&b, "<p style=\"margin:0 0 8px;font-size:12px;color:#0F766E;\"><strong>Remediation:</strong> %s</p>", html.EscapeString(truncateString(item.Remediation, 300)))
		}
		if link := strings.TrimSpace(item.LinkURL); link != "" {
			fmt.Fprintf(&b, "<a href=\"%s\" style=\"display:inline-block;font-size:12px;color:#2563EB;text-decoration:none;font-weight:600;\">View in SECRA &rarr;</a>", html.EscapeString(link))
		}
		b.WriteString("</div>")
	}

	b.WriteString("</div>")
	b.WriteString("<div style=\"background:#F1F5F9;padding:12px 24px;font-size:11px;color:#64748B;\">SECRA v2 Proactive Vulnerability Intelligence Platform</div>")
	b.WriteString("</div></body></html>")
	return b.String()
}
