package notifier

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
)

var _ Notifier = (*EmailNotifier)(nil)
var _ ConfigDescriber = (*EmailNotifier)(nil)

type EmailNotifier struct{}

type EmailProviderConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	Password   string `json:"password"`
	From       string `json:"from"`
	Encryption string `json:"encryption"`
}

type EmailUserConfig struct {
	To string `json:"to"`
}

func (e *EmailNotifier) Type() string { return "email" }

func (e *EmailNotifier) ProviderConfigFields() []ConfigField {
	return []ConfigField{
		{Key: "host", Label: "SMTP Host", Type: "text", Required: true,
			Placeholder: "smtp.gmail.com",
			Description: "Hostname of your outgoing SMTP server."},
		{Key: "port", Label: "SMTP Port", Type: "number", Required: true,
			Placeholder: "587",
			Description: "Common: 587 (STARTTLS), 465 (SSL/TLS), 25 (NONE)."},
		{Key: "user", Label: "Username", Type: "text", Required: true,
			Description: "SMTP login username — usually the From address."},
		{Key: "password", Label: "Password", Type: "password", Required: true,
			Description: "App password recommended; do not use your main account password."},
		{Key: "from", Label: "From Address", Type: "text", Required: true,
			Placeholder: "noreply@example.com",
			Description: "Email address users will see in the From header."},
		{Key: "encryption", Label: "Encryption", Type: "select", Required: true,
			Description: "Transport encryption mode for the SMTP connection.",
			Options: []FieldOption{
				{Value: "STARTTLS", Label: "STARTTLS (recommended, port 587)"},
				{Value: "SSL", Label: "SSL/TLS (port 465)"},
				{Value: "NONE", Label: "None (insecure, plaintext)"},
			}},
	}
}

func (e *EmailNotifier) UserConfigFields() []ConfigField {
	return nil
}

func (e *EmailNotifier) ValidateProviderConfig(config json.RawMessage) error {
	var cfg EmailProviderConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("invalid email provider config: %w", err)
	}
	if cfg.Host == "" {
		return fmt.Errorf("host is required")
	}
	if cfg.Port == 0 {
		return fmt.Errorf("port is required")
	}
	if cfg.From == "" {
		return fmt.Errorf("from address is required")
	}
	return nil
}

func (e *EmailNotifier) ValidateUserConfig(_ json.RawMessage) error {
	return nil
}

func (e *EmailNotifier) Send(_ context.Context, opts SendOptions) error {
	var provCfg EmailProviderConfig
	if err := json.Unmarshal(opts.ProviderConfig, &provCfg); err != nil {
		return fmt.Errorf("invalid email provider config: %w", err)
	}

	var userCfg EmailUserConfig
	if err := json.Unmarshal(opts.UserConfig, &userCfg); err != nil {
		return fmt.Errorf("invalid email user config: %w", err)
	}
	if userCfg.To == "" {
		return fmt.Errorf("recipient email (to) is required")
	}

	addr := net.JoinHostPort(provCfg.Host, strconv.Itoa(provCfg.Port))

	msg := "From: " + provCfg.From + "\r\n" +
		"To: " + userCfg.To + "\r\n" +
		"Subject: " + opts.Subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=\"UTF-8\"\r\n" +
		"\r\n" +
		opts.Body

	var auth smtp.Auth
	if provCfg.User != "" && provCfg.Password != "" {
		auth = smtp.PlainAuth("", provCfg.User, provCfg.Password, provCfg.Host)
	}

	encryption := strings.ToUpper(provCfg.Encryption)

	switch encryption {
	case "SSL", "SSL/TLS", "TLS":
		tlsConfig := &tls.Config{ServerName: provCfg.Host}
		conn, err := tls.Dial("tcp", addr, tlsConfig)
		if err != nil {
			return fmt.Errorf("tls dial failed: %w", err)
		}
		defer conn.Close()

		client, err := smtp.NewClient(conn, provCfg.Host)
		if err != nil {
			return fmt.Errorf("smtp client creation failed: %w", err)
		}
		defer client.Close()

		return executeSMTP(client, auth, provCfg.From, userCfg.To, msg)

	default: // STARTTLS or unspecified
		client, err := smtp.Dial(addr)
		if err != nil {
			return fmt.Errorf("smtp dial failed: %w", err)
		}
		defer client.Close()

		tlsConfig := &tls.Config{ServerName: provCfg.Host}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("starttls failed: %w", err)
		}

		return executeSMTP(client, auth, provCfg.From, userCfg.To, msg)
	}
}

func executeSMTP(client *smtp.Client, auth smtp.Auth, from, to, msg string) error {
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp RCPT TO failed: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA failed: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("smtp write failed: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data failed: %w", err)
	}
	return client.Quit()
}

// BuildEmailUserConfigJSON returns the JSON body that the dispatcher and the
// admin/user test endpoints inject as the per-channel user config for email.
// Email is the only provider that has no user-side fields — the recipient is
// always the user's account email.
func BuildEmailUserConfigJSON(toEmail string) ([]byte, error) {
	return json.Marshal(map[string]string{"to": toEmail})
}
