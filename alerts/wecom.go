package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/infrashift/lantern/internal/assert"
)

// weComMarkdownLimit caps WeCom group bot markdown content at 4096 bytes.
const weComMarkdownLimit = 4096

// weComChannel sends Markdown messages to a WeCom group robot.
type weComChannel struct{}

func (weComChannel) Kind() string {
	kind := KindWeCom
	assert.That(kind == "wecom", "WeCom kind must equal wecom")
	return kind
}

func (weComChannel) DefaultRatePerMin() int {
	rate := 20
	assert.That(rate > 0, "WeCom rate limit must be positive")
	return rate
}

// SecretKeys returns webhook because the URL query key is the sole WeCom credential.
func (weComChannel) SecretKeys() []string {
	keys := []string{"webhook"}
	assert.That(len(keys) == 1, "WeCom secret keys must have one entry")
	return keys
}

// DestinationKeys returns webhook, which acts as both target and credential.
func (weComChannel) DestinationKeys() []string {
	keys := []string{"webhook"}
	assert.That(len(keys) == 1, "WeCom destination keys must have one entry")
	return keys
}

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook URL")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	assert.That(hook != "", "validated WeCom webhook must not be empty")
	assert.That(validateHTTPURL(hook) == nil, "validated WeCom webhook must pass URL check")
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "WeCom Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// Truncate client-side to 4096 bytes so WeCom accepts the first items instead of a full reject.
	content, kept := markdownBody(m, weComMarkdownLimit)
	assert.That(len(content) <= weComMarkdownLimit, "WeCom markdown content must fit 4096-byte cap")
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	if err := parseWeComResponse(raw); err != nil {
		return 0, err
	}
	assert.That(kept >= 0 && kept <= len(m.Items), "WeCom kept count must stay within item count")
	return kept, nil
}

func parseWeComResponse(raw []byte) error {
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("failed to parse WeCom response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// Error 45009 signals a temporary rate limit and stays retryable.
		if res.ErrCode == 45009 {
			return fmt.Errorf("WeCom rate limited %d: %s", res.ErrCode, res.ErrMsg)
		}
		// Other non-zero codes such as 93000 show a permanent config error.
		return Permanent(fmt.Errorf("WeCom returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	assert.That(res.ErrCode == 0, "successful WeCom response must have zero errcode")
	assert.That(len(raw) > 0, "parsed WeCom response must not be empty")
	return nil
}
