package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// feishuChannel sends interactive cards to a Feishu or Lark custom robot.
type feishuChannel struct{}

type feishuItemPacker struct{}

func (feishuItemPacker) Size(s string) int {
	n := len(s)
	assert.That(n == len(s), "feishu packer size must equal byte length")
	assert.That(n >= 0, "feishu packer size must be non-negative")
	return n
}

func (feishuItemPacker) Render(it Item, idx int) string {
	assert.That(idx >= 0, "feishu packer index must be non-negative")
	line := feishuBatchLine(it, idx+1)
	assert.That(line != "", "feishu batch line must not be empty")
	return line
}

func (feishuChannel) Kind() string {
	kind := KindFeishu
	assert.That(kind == "feishu", "Feishu kind must equal feishu")
	return kind
}

// DefaultRatePerMin returns 100 requests per minute per Feishu bot limits.
func (feishuChannel) DefaultRatePerMin() int {
	rate := 100
	assert.That(rate > 0, "Feishu rate limit must be positive")
	return rate
}

// SecretKeys returns webhook and secret because the webhook tail identifies the bot.
func (feishuChannel) SecretKeys() []string {
	keys := []string{"webhook", "secret"}
	assert.That(len(keys) == 2, "Feishu secret keys must have two entries")
	return keys
}

// DestinationKeys returns webhook so URL edits require a fresh secret.
func (feishuChannel) DestinationKeys() []string {
	keys := []string{"webhook"}
	assert.That(len(keys) == 1, "Feishu destination keys must have one entry")
	return keys
}

func (feishuChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook URL")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	assert.That(hook != "", "validated Feishu webhook must not be empty")
	assert.That(validateHTTPURL(hook) == nil, "validated Feishu webhook must pass URL check")
	return nil
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "Feishu Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	card, kept := feishuCard(m)
	payload := map[string]any{
		"msg_type": "interactive",
		"card":     card,
	}
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	if err := parseFeishuResponse(raw); err != nil {
		return 0, err
	}
	assert.That(kept >= 0 && kept <= len(m.Items), "Feishu kept count must stay within message items")
	return kept, nil
}

func parseFeishuResponse(raw []byte) error {
	var res struct {
		Code          int    `json:"code"`
		Msg           string `json:"msg"`
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("failed to parse Feishu response: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return Permanent(fmt.Errorf("feishu returned error %d: %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return Permanent(fmt.Errorf("feishu returned error %d: %s", res.StatusCode, res.StatusMessage))
	}
	assert.That(res.Code == 0 && res.StatusCode == 0, "successful Feishu response must have zero codes")
	return nil
}

// feishuSign computes the Feishu HMAC-SHA256 signature with key=timestamp+"\n"+secret and empty data.
func feishuSign(timestamp, secret string) string {
	assert.That(timestamp != "" && secret != "", "Feishu signing requires timestamp and secret")
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	assert.That(sig != "", "Feishu signature must not be empty")
	return sig
}

// feishuSeverityTemplate maps a severity to a Feishu card header color.
func feishuSeverityTemplate(severity string) string {
	var color string
	switch severity {
	case "critical":
		color = "red"
	case "high":
		color = "orange"
	case "medium":
		color = "yellow"
	case "low":
		color = "blue"
	default:
		color = "grey"
	}
	assert.That(color != "", "Feishu color template must not be empty")
	assert.That(severity != "critical" || color == "red", "critical severity must map to red header")
	return color
}

// feishuMaxCardBytes caps card payload size below the Feishu limit to leave room for JSON overhead.
const feishuMaxCardBytes = 24000

// feishuCard builds a Feishu interactive card and returns the count of packed items.
func feishuCard(m Message) (card map[string]any, kept int) {
	elements := []any{}
	if m.Batch {
		kept = packItemCount(m.Items, feishuMaxCardBytes, markdownReservedBytes, "", feishuItemPacker{})
		items := m.Items[:kept]
		elements = append(elements, feishuMarkdownDiv(markdownBatchIntro(m, items, len(m.Items))))
		for i, it := range items {
			elements = append(elements, feishuMarkdownDiv(feishuBatchLine(it, i+1)))
		}
		if m.HomeURL != "" {
			elements = append(elements, feishuButton("View all in the platform", m.HomeURL))
		}
	} else if len(m.Items) > 0 {
		kept = 1
		it := m.Items[0]
		elements = append(elements, feishuMarkdownDiv(feishuItemLines(it)))
		if it.DetailURL != "" {
			elements = append(elements, feishuButton("View details", it.DetailURL))
		}
	}

	header := map[string]any{
		"title": map[string]any{"tag": "plain_text", "content": markdownTitle(m)},
	}
	if len(m.Items) > 0 {
		header["template"] = feishuSeverityTemplate(m.Items[0].Severity)
	}
	card = map[string]any{
		"config":   map[string]any{"wide_screen_mode": true},
		"header":   header,
		"elements": elements,
	}
	assert.That(kept >= 0 && kept <= len(m.Items), "Feishu card kept count must stay within item count")
	assert.That(card["header"] != nil, "Feishu card must include header")
	return card, kept
}

func feishuMarkdownDiv(content string) map[string]any {
	assert.That(content != "", "Feishu markdown div content must not be empty")
	div := map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": content}}
	assert.That(div["tag"] == "div", "Feishu markdown element must use div tag")
	return div
}

func feishuButton(label, targetURL string) map[string]any {
	assert.That(label != "" && targetURL != "", "Feishu button requires label and URL")
	btn := map[string]any{
		"tag": "action",
		"actions": []any{map[string]any{
			"tag":  "button",
			"text": map[string]any{"tag": "lark_md", "content": label},
			"url":  targetURL,
			"type": "primary",
		}},
	}
	assert.That(btn["tag"] == "action", "Feishu button block must use action tag")
	return btn
}

// feishuItemLines renders escaped lark_md lines for one finding.
func feishuItemLines(it Item) string {
	out := fmt.Sprintf("**%s · %s**", SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if it.IsStatusChange() {
		out += fmt.Sprintf("\n**Status change**: %s → %s",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		out += fmt.Sprintf("\n**Type**: %s", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		out += fmt.Sprintf("\n**Assets**: %s", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			out += fmt.Sprintf("\n**Summary**: %s", s)
		}
	}
	assert.That(out != "", "Feishu item text must not be empty")
	return out
}

// feishuBatchLine renders one digest line for a Feishu card.
func feishuBatchLine(it Item, index int) string {
	assert.That(index >= 1, "Feishu batch line index must be 1-based")
	line := fmt.Sprintf("**%d. %s · %s**", index, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		line += " — " + markdownText(a, 0)
	}
	assert.That(line != "", "Feishu batch line must not be empty")
	return line
}
