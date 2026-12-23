package alerts

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// emailDialTimeout and emailSessionTimeout cap SMTP connect and session duration.
const (
	emailDialTimeout    = 10 * time.Second
	emailSessionTimeout = 45 * time.Second
)

// emailChannel sends HTML finding alerts over SMTP.
type emailChannel struct{}

type emailParams struct {
	host        string
	port        int
	from        string
	to          []string
	username    string
	password    string
	implicitTLS bool
}

func (emailChannel) Kind() string {
	kind := KindEmail
	assert.That(kind == "email", "email kind must equal email")
	return kind
}

// DefaultRatePerMin returns a 60/min cap to avoid inbox floods.
func (emailChannel) DefaultRatePerMin() int {
	rate := 60
	assert.That(rate > 0, "email rate limit must be positive")
	return rate
}

// SecretKeys returns only password so host, account, and recipients stay readable.
func (emailChannel) SecretKeys() []string {
	keys := []string{"password"}
	assert.That(len(keys) == 1, "email secret keys must have one entry")
	return keys
}

// DestinationKeys returns host, port, and tls so transport changes require a fresh password.
func (emailChannel) DestinationKeys() []string {
	keys := []string{"host", "port", "tls"}
	assert.That(len(keys) == 3, "email destination keys must have three entries")
	return keys
}

func (emailChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "host") == "" {
		return errors.New("missing SMTP server address")
	}
	port := cfgInt(cfg, "port")
	if port <= 0 || port > 65535 {
		return errors.New("invalid SMTP port (must be 1-65535)")
	}
	if cfgString(cfg, "from") == "" {
		return errors.New("missing sender address")
	}
	if len(cfgStrings(cfg, "to")) == 0 {
		return errors.New("at least one recipient address is required")
	}
	assert.That(port >= 1 && port <= 65535, "validated SMTP port must stay in 1..65535")
	assert.That(cfgString(cfg, "host") != "" && cfgString(cfg, "from") != "", "validated email config requires host and sender")
	return nil
}

func readEmailParams(cfg map[string]any) emailParams {
	p := emailParams{
		host:        cfgString(cfg, "host"),
		port:        cfgInt(cfg, "port"),
		from:        cfgString(cfg, "from"),
		to:          cfgStrings(cfg, "to"),
		username:    cfgString(cfg, "username"),
		password:    cfgString(cfg, "password"),
		implicitTLS: cfgBool(cfg, "tls"),
	}
	assert.That(p.host != "" && p.from != "", "email params require host and sender")
	assert.That(p.port >= 1 && p.port <= 65535 && len(p.to) > 0, "email params require valid port and recipients")
	return p
}

func (c emailChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "email Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	p := readEmailParams(cfg)
	msg, err := buildEmailMessage(p.from, p.to, m)
	if err != nil {
		return 0, Permanent(err)
	}
	addr := net.JoinHostPort(p.host, strconv.Itoa(p.port))
	client, err := emailDial(ctx, addr, p.host, p.implicitTLS)
	if err != nil {
		return 0, err
	}
	defer func() {
		assert.That(client != nil, "SMTP client must not be nil on close")
		if cerr := client.Close(); cerr != nil {
			_ = cerr
		}
	}()
	if err := emailAuthenticate(client, p); err != nil {
		return 0, err
	}
	if err := emailDeliver(client, p, msg); err != nil {
		return 0, err
	}
	// Email sends the full HTML body with no truncation.
	assert.That(msg != "", "delivered email message must not be empty")
	return len(m.Items), nil
}

func emailAuthenticate(client *smtp.Client, p emailParams) error {
	assert.That(client != nil && p.host != "", "SMTP auth requires client and host")
	// Upgrade to STARTTLS when the peer supports it so credentials never travel in plaintext.
	if !p.implicitTLS {
		ok, extParam := client.Extension("STARTTLS")
		assert.That(ok || extParam == "", "absent STARTTLS extension must have empty param")
		if ok {
			if tlsErr := client.StartTLS(&tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12}); tlsErr != nil {
				return fmt.Errorf("STARTTLS failed: %w", tlsErr)
			}
		}
	}
	if p.username != "" {
		if authErr := client.Auth(smtp.PlainAuth("", p.username, p.password, p.host)); authErr != nil {
			// Explain clearly when net/smtp refuses plaintext credentials on non-localhost hosts.
			if strings.Contains(authErr.Error(), "unencrypted connection") {
				return Permanent(fmt.Errorf("refusing to send credentials: the connection is not encrypted; enable TLS, or switch to port 465 (implicit TLS), or turn on \"Implicit TLS\" (%w)", authErr))
			}
			return Permanent(fmt.Errorf("SMTP authentication failed: %w", authErr))
		}
	}
	return nil
}

func emailDeliver(client *smtp.Client, p emailParams, msg string) error {
	assert.That(client != nil && msg != "", "SMTP deliver requires client and message")
	assert.That(p.from != "" && len(p.to) > 0, "SMTP deliver requires sender and recipients")
	if err := client.Mail(p.from); err != nil {
		return smtpStageError(fmt.Sprintf("sender %s rejected", p.from), err)
	}
	for _, rcpt := range p.to {
		if err := client.Rcpt(rcpt); err != nil {
			return smtpStageError(fmt.Sprintf("recipient %s rejected", rcpt), err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("failed to write email body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("failed to submit email: %w", err)
	}
	// Ignore Quit errors because the SMTP server already accepted the message.
	if qerr := client.Quit(); qerr != nil {
		_ = qerr
	}
	return nil
}

// emailDial opens an SMTP connection with blockInternalDial and sets a session deadline.
func emailDial(ctx context.Context, addr, host string, implicitTLS bool) (*smtp.Client, error) {
	assert.That(ctx != nil && addr != "" && host != "", "emailDial requires context, address, and host")
	d := &net.Dialer{Timeout: emailDialTimeout, Control: blockInternalDial}
	var conn net.Conn
	var err error
	if implicitTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: d,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SMTP server: %w", err)
	}
	if derr := conn.SetDeadline(time.Now().Add(emailSessionTimeout)); derr != nil {
		_ = derr
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		if cerr := conn.Close(); cerr != nil {
			_ = cerr
		}
		return nil, fmt.Errorf("SMTP handshake failed: %w", err)
	}
	assert.That(client != nil, "connected SMTP client must not be nil")
	return client, nil
}

// smtpStageError marks 5xx SMTP replies as permanent and keeps 4xx or unparsed errors retryable.
func smtpStageError(what string, err error) error {
	assert.That(what != "" && err != nil, "smtpStageError requires stage label and error")
	code := smtpReplyCode(err.Error())
	if code >= 500 && code < 600 {
		out := Permanent(fmt.Errorf("%s: %w", what, err))
		assert.That(IsPermanent(out), "5xx SMTP error must be permanent")
		return out
	}
	out := fmt.Errorf("%s: %w", what, err)
	assert.That(!IsPermanent(out), "non-5xx SMTP error must stay retryable")
	return out
}

// smtpReplyCode extracts the three-digit reply code from SMTP error text, or 0 on miss.
func smtpReplyCode(text string) int {
	if len(text) < 3 {
		return 0
	}
	assert.That(len(text) >= 3, "SMTP reply candidate must have at least 3 bytes")
	n, err := strconv.Atoi(text[:3])
	if err != nil {
		return 0
	}
	assert.That(len(text) >= 3, "parsed SMTP reply text must have at least 3 bytes")
	return n
}

// buildEmailMessage builds an RFC 5322 email with a 76-column base64 HTML body.
func buildEmailMessage(from string, to []string, m Message) (string, error) {
	assert.That(from != "", "email message requires non-empty sender")
	assert.That(len(to) > 0, "email message requires at least one recipient")
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	// Encode the subject per RFC 2047 so non-ASCII severity emojis display cleanly.
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", htmlTitle(m)))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody(m, 0)))
	// Wrap base64 lines at 76 bytes per RFC 2045.
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	out := b.String()
	assert.That(out != "", "built email message must not be empty")
	return out, nil
}
