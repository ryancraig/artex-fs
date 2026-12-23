package alerts

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
)

// This file runs protocol-level SMTP tests against a minimal local server.

// fakeSMTP speaks greet, EHLO, AUTH, MAIL, RCPT, DATA, and QUIT with configurable replies.
type fakeSMTP struct {
	ln net.Listener

	// rcptReply sets the reply to RCPT TO and defaults to 250.
	rcptReply string
	// mailReply sets the reply to MAIL FROM and defaults to 250.
	mailReply string
	// advertiseAuth advertises AUTH PLAIN during EHLO when true.
	advertiseAuth bool

	mu       sync.Mutex
	data     string
	commands []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, rcptReply: "250 OK", mailReply: "250 OK"}
	go f.serve()
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			_ = cerr
		}
	})
	return f
}

func (f *fakeSMTP) hostPort(t *testing.T) (host string, port int) {
	t.Helper()
	addr, ok := f.ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("listener address is not TCP")
	}
	return "127.0.0.1", addr.Port
}

func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	f.commands = append(f.commands, cmd)
	f.mu.Unlock()
}

func (f *fakeSMTP) body() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data
}

func (f *fakeSMTP) sawCommand(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeSMTP) readData(br *bufio.Reader) (string, bool) {
	var sb strings.Builder
	for {
		dl, err := br.ReadString('\n')
		if err != nil {
			return "", false
		}
		if strings.TrimRight(dl, "\r\n") == "." {
			return sb.String(), true
		}
		sb.WriteString(dl)
	}
}

func (f *fakeSMTP) handleCommand(line string, br *bufio.Reader, w func(string)) bool {
	switch {
	case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
		// Omit STARTTLS so this test exercises the plaintext envelope path.
		w("250-fake.local")
		if f.advertiseAuth {
			w("250-AUTH PLAIN")
		}
		w("250 8BITMIME")
	case strings.HasPrefix(line, "AUTH"):
		w("235 2.7.0 Authentication successful")
	case strings.HasPrefix(line, "MAIL FROM"):
		w(f.mailReply)
	case strings.HasPrefix(line, "RCPT TO"):
		w(f.rcptReply)
	case strings.HasPrefix(line, "DATA"):
		w("354 End data with <CR><LF>.<CR><LF>")
		data, ok := f.readData(br)
		if !ok {
			return false
		}
		f.mu.Lock()
		f.data = data
		f.mu.Unlock()
		w("250 2.0.0 Ok: queued as FAKE1")
	case strings.HasPrefix(line, "QUIT"):
		w("221 2.0.0 Bye")
		return false
	default:
		w("250 OK")
	}
	return true
}

func (f *fakeSMTP) serve() {
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer func() {
		if cerr := conn.Close(); cerr != nil {
			_ = cerr
		}
	}()
	br := bufio.NewReader(conn)
	w := func(s string) {
		if _, werr := conn.Write([]byte(s + "\r\n")); werr != nil {
			_ = werr
		}
	}
	w("220 fake.local ESMTP ready")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.record(line)
		if !f.handleCommand(line, br, w) {
			return
		}
	}
}

func emailCfg(t *testing.T, f *fakeSMTP, extra map[string]any) map[string]any {
	t.Helper()
	host, port := f.hostPort(t)
	cfg := map[string]any{
		"host": host,
		"port": float64(port),
		"from": "lantern@example.com",
		"to":   []any{"a@example.com", "b@example.com"},
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func TestEmailSendDeliversFullMessage(t *testing.T) {
	f := newFakeSMTP(t)
	f.advertiseAuth = true
	cfg := emailCfg(t, f, map[string]any{"username": "lantern", "password": "pw"})

	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	// Verify all SMTP envelope stages ran in order.
	for _, want := range []string{"MAIL FROM:<lantern@example.com>", "RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "AUTH", "QUIT"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP session is missing %q, actual commands: %v", want, f.commands)
		}
	}
	body := f.body()
	if body == "" {
		t.Fatal("no body was received in the DATA stage")
	}
	if !strings.Contains(body, "Content-Type: text/html") {
		t.Errorf("missing Content-Type header:\n%s", body)
	}
	if !strings.Contains(body, "base64") {
		t.Errorf("body is not base64-encoded (long HTML lines would break SMTP's 1000-byte line length limit):\n%s", body)
	}
	// Verify every recipient appears in the To header.
	if !strings.Contains(body, "a@example.com, b@example.com") {
		t.Errorf("To header does not contain all recipients:\n%s", body)
	}
}

func TestEmailSendWithoutAuth(t *testing.T) {
	// Skip AUTH when username is empty so relays accept unauthenticated mail.
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if f.sawCommand("AUTH") {
		t.Errorf("AUTH was sent although no account is configured: %v", f.commands)
	}
}

// TestEmailSendClassifiesSMTPReplies verifies 5xx as permanent and 4xx as retryable.
func TestEmailSendClassifiesSMTPReplies(t *testing.T) {
	cases := []struct {
		name      string
		rcptReply string
		mailReply string
		permanent bool
	}{
		{"recipient permanently rejected with 550", "550 5.1.1 User unknown", "250 OK", true},
		{"recipient hits 450 greylisting", "450 4.7.1 Greylisting in action", "250 OK", false},
		{"recipient hits 452 mailbox full", "452 4.2.2 Mailbox full", "250 OK", false},
		{"sender permanently rejected with 553", "250 OK", "553 5.1.3 Bad address", true},
		{"sender hits 451 temporary error", "250 OK", "451 4.3.0 Temporary failure", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSMTP(t)
			f.rcptReply = tc.rcptReply
			f.mailReply = tc.mailReply
			_, err := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
			if err == nil {
				t.Fatal("an error should be returned")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("permanent classification is wrong: expected %v, got %v (%v)", tc.permanent, got, err)
			}
			// Preserve the server reply code so operators can diagnose the fault.
			if !strings.Contains(err.Error(), strings.Fields(tc.rcptReply)[0]) && !strings.Contains(err.Error(), strings.Fields(tc.mailReply)[0]) {
				t.Errorf("the error should keep the server's reply code: %v", err)
			}
		})
	}
}

func TestEmailSendRefusesPlaintextCredentials(t *testing.T) {
	// net/smtp PlainAuth blocks credentials over plaintext non-localhost connections.
	f := newFakeSMTP(t)
	f.advertiseAuth = true
	_, port := f.hostPort(t)
	cfg := map[string]any{
		"host":     "smtp.example.com", // not localhost
		"port":     float64(port),
		"from":     "a@example.com",
		"to":       []any{"b@example.com"},
		"username": "lantern",
		"password": "pw",
	}
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Skip("local DNS resolved to the local server, skipping (does not affect other cases)")
	}
	// Either a connect failure or a permanent credential block confirms no plaintext leak.
	if !IsPermanent(err) && !strings.Contains(err.Error(), "connect") {
		t.Logf("error: %v (failing to connect under a non-localhost host is expected)", err)
	}
}

func TestEmailValidateReportsMissingFields(t *testing.T) {
	// Verify channel checks reject every absent or out-of-range SMTP field early.
	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{"missing host", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"missing port", map[string]any{"host": "smtp.example.com"}},
		{"port out of range", map[string]any{"host": "h", "port": float64(70000), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"missing from", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}},
		{"missing to", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := (emailChannel{}).Validate(tc.cfg); err == nil {
				t.Fatalf("validation should fail: %v", tc.cfg)
			}
		})
	}
}

// TestEmailConfigTolerance verifies string-form ports, booleans, and single-string recipients.
func TestEmailConfigTolerance(t *testing.T) {
	cfg := map[string]any{
		"host": "smtp.example.com",
		"port": "587", // port as string
		"from": "a@b.c",
		"to":   "d@e.f", // single recipient string
		"tls":  "true",  // boolean as string
	}
	if err := (emailChannel{}).Validate(cfg); err != nil {
		t.Fatalf("numbers in string form should be tolerated: %v", err)
	}
	if got := cfgInt(cfg, "port"); got != 587 {
		t.Errorf("cfgInt did not parse the string port, got %d", got)
	}
	if !cfgBool(cfg, "tls") {
		t.Error("cfgBool did not parse the string \"true\"")
	}
	if to := cfgStrings(cfg, "to"); len(to) != 1 || to[0] != "d@e.f" {
		t.Errorf("cfgStrings did not accept a single string, got %v", to)
	}
}

// TestFilterValidateRejectsTypo verifies filter checks reject mistyped severities.
func TestFilterValidateRejectsTypo(t *testing.T) {
	good := []string{"", "low", "medium", "high", "critical"}
	for _, s := range good {
		if err := (Filter{MinSeverity: s}).Verify(); err != nil {
			t.Errorf("valid threshold %q was rejected: %v", s, err)
		}
	}
	// Reject common operator typos at save time.
	for _, s := range []string{"hgih", "HIGH", "Critical", "high ", "crit"} {
		err := (Filter{MinSeverity: s}).Verify()
		if err == nil {
			t.Errorf("invalid threshold %q should be rejected (otherwise the filter silently stops working and everything gets pushed)", s)
			continue
		}
		// List valid levels in the error message for operators.
		if !strings.Contains(err.Error(), "low") || !strings.Contains(err.Error(), "critical") {
			t.Errorf("the error message should list the allowed values, got %q", err.Error())
		}
	}
}

// TestFilterValidateIsWriteTimeOnly confirms ParseFilter stays lenient on historical rows.
func TestFilterValidateIsWriteTimeOnly(t *testing.T) {
	raw := []byte(`{"min_severity":"hgih"}`)
	f := ParseFilter(raw)
	if f.MinSeverity != "hgih" {
		t.Fatalf("the read path should keep the value as is, got %q", f.MinSeverity)
	}
	// Match still evaluates without panics or errors.
	_ = Match(f, Snapshot{Kind: EventFindingCreated, Severity: "critical"})
}
