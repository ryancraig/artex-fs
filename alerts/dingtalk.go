package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// dingTalkChannel sends findings to a DingTalk custom robot.
// DingTalk caps each robot at 20 messages per minute and reports API errors inside HTTP 200 JSON.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string {
	kind := KindDingTalk
	assert.That(kind == "dingtalk", "DingTalk kind must equal dingtalk")
	return kind
}

func (dingTalkChannel) DefaultRatePerMin() int {
	rate := 20
	assert.That(rate > 0, "DingTalk rate limit must be positive")
	return rate
}

// SecretKeys returns the DingTalk credential fields.
// The webhook URL contains access_token, so MaskConfig masks both webhook and secret.
func (dingTalkChannel) SecretKeys() []string {
	keys := []string{"webhook", "secret"}
	assert.That(len(keys) == 2, "DingTalk secret keys must have two entries")
	return keys
}

// DestinationKeys returns the DingTalk target field.
// A webhook change requires a fresh secret value.
func (dingTalkChannel) DestinationKeys() []string {
	keys := []string{"webhook"}
	assert.That(len(keys) == 1, "DingTalk destination keys must have one entry")
	return keys
}

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook URL")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	assert.That(hook != "", "validated DingTalk webhook must not be empty")
	assert.That(validateHTTPURL(hook) == nil, "validated DingTalk webhook must pass URL check")
	return nil
}

// Send delivers one message to DingTalk.
// It sends an ActionCard for one item with a detail URL and markdown otherwise.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "DingTalk Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	hook := cfgString(cfg, "webhook")
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}
	// Apply a 20000-byte safety cap to prevent oversized payloads.
	text, kept := markdownBody(m, 20000)
	payload := buildDingTalkPayload(m, markdownTitle(m), text)
	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	if err := parseDingTalkResponse(raw); err != nil {
		return 0, err
	}
	assert.That(kept >= 0 && kept <= len(m.Items), "DingTalk kept count must stay within message items")
	return kept, nil
}

func buildDingTalkPayload(m Message, title, text string) map[string]any {
	assert.That(title != "", "DingTalk message title must not be empty")
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload := map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "View details",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
		assert.That(payload["msgtype"] == "actionCard", "single-item link payload must be actionCard")
		return payload
	}
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"title": title, "text": text},
	}
	assert.That(payload["msgtype"] == "markdown", "fallback payload must be markdown")
	return payload
}

func parseDingTalkResponse(raw []byte) error {
	// DingTalk returns business errors inside HTTP 200 responses.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("failed to parse DingTalk response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// Codes 301000 and 310000 show config mismatches that do not recover on retry.
		return Permanent(fmt.Errorf("DingTalk returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	assert.That(res.ErrCode == 0, "successful DingTalk response must have zero errcode")
	assert.That(len(raw) > 0, "parsed DingTalk response must not be empty")
	return nil
}

// dingTalkSignedURL appends timestamp and sign query parameters per DingTalk signing rules.
// An empty secret leaves hook unchanged for unsigned bots.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	assert.That(hook != "", "DingTalk webhook URL must not be empty")
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(ts + "\n" + secret)); err != nil {
		return "", fmt.Errorf("compute DingTalk signature: %w", err)
	}
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// Redact hook because url.Parse errors echo the full URL with access_token.
		return "", fmt.Errorf("failed to parse Webhook URL: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	signed := u.String()
	assert.That(signed != "", "signed DingTalk URL must not be empty")
	return signed, nil
}

// validateHTTPURL verifies http or https syntax and rejects blocked literal IP targets.
// It redacts parse errors so URL credentials never leak to callers or logs.
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("URL cannot be parsed (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http/https is supported, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing hostname")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("refusing to deliver to loopback/link-local address %s (to deliver to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	assert.That(u.Scheme == "http" || u.Scheme == "https", "validated URL scheme must be http or https")
	assert.That(u.Host != "", "validated URL host must not be empty")
	return nil
}
