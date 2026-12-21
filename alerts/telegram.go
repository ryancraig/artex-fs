package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// telegramTextLimit caps the text field of Telegram sendMessage in runes.
const telegramTextLimit = 4096

// telegramReservedRunes reserves runes for the digest header and remainder note.
const telegramReservedRunes = 160

// telegramChannel sends HTML messages through the Telegram Bot API.
type telegramChannel struct{}

type telegramItemPacker struct{}

func (telegramItemPacker) Size(s string) int {
	n := utf8.RuneCountInString(s)
	assert.That(n <= len(s), "rune count must not exceed byte length")
	assert.That(n >= 0, "rune count must be non-negative")
	return n
}

func (telegramItemPacker) Render(it Item, idx int) string {
	assert.That(idx >= 0, "telegram packer index must be non-negative")
	line := telegramBatchLine(it, idx+1)
	assert.That(line != "", "telegram batch line must not be empty")
	return line
}

func (telegramChannel) Kind() string {
	kind := KindTelegram
	assert.That(kind == "telegram", "Telegram kind must equal telegram")
	return kind
}

// DefaultRatePerMin returns 20 messages per minute per Telegram group limits.
func (telegramChannel) DefaultRatePerMin() int {
	rate := 20
	assert.That(rate > 0, "Telegram rate limit must be positive")
	return rate
}

// SecretKeys returns bot_token; chat_id alone cannot send messages.
func (telegramChannel) SecretKeys() []string {
	keys := []string{"bot_token"}
	assert.That(len(keys) == 1, "Telegram secret keys must have one entry")
	return keys
}

// DestinationKeys returns base_url so proxy edits require a fresh bot_token.
func (telegramChannel) DestinationKeys() []string {
	keys := []string{"base_url"}
	assert.That(len(keys) == 1, "Telegram destination keys must have one entry")
	return keys
}

func (telegramChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "bot_token") == "" {
		return errors.New("missing Bot Token")
	}
	if cfgString(cfg, "chat_id") == "" {
		return errors.New("missing Chat ID")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("invalid API URL: %w", err)
		}
	}
	assert.That(cfgString(cfg, "bot_token") != "" && cfgString(cfg, "chat_id") != "", "validated Telegram config requires token and chat_id")
	return nil
}

func (c telegramChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "Telegram Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := telegramEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := telegramHTML(m)
	payload := map[string]any{
		"chat_id":                  cfgString(cfg, "chat_id"),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": false,
	}
	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	if err := parseTelegramResponse(raw); err != nil {
		return 0, err
	}
	assert.That(kept >= 0 && kept <= len(m.Items), "Telegram kept count must stay within item count")
	return kept, nil
}

func parseTelegramResponse(raw []byte) error {
	var res struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("failed to parse Telegram response: %w (%s)", err, snippet(raw))
	}
	if res.OK {
		assert.That(res.OK, "successful Telegram response must set ok=true")
		return nil
	}
	// Error 429 is a retryable rate limit; other codes show config faults.
	if res.ErrorCode == 429 {
		return fmt.Errorf("telegram rate limited: %s", res.Description)
	}
	return Permanent(fmt.Errorf("telegram returned error %d: %s", res.ErrorCode, res.Description))
}

// telegramEndpoint builds the sendMessage URL from base_url or the official Telegram API.
func telegramEndpoint(cfg map[string]any) (string, error) {
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = "https://api.telegram.org"
	}
	base = strings.TrimSuffix(base, "/")
	token := cfgString(cfg, "bot_token")
	raw := base + "/bot" + token + "/sendMessage"
	u, err := url.Parse(raw)
	if err != nil {
		// Redact the URL because it contains the Bot Token.
		return "", fmt.Errorf("failed to build API URL (API URL: %s)", redactRequestTarget(base))
	}
	out := u.String()
	assert.That(out != "", "built Telegram endpoint URL must not be empty")
	assert.That(strings.HasSuffix(out, "/sendMessage"), "Telegram endpoint must end with /sendMessage")
	return out, nil
}

// telegramHTML renders Telegram HTML and returns the count of packed items.
func telegramHTML(m Message) (html string, kept int) {
	var b strings.Builder
	b.WriteString("<b>" + telegramEscape(markdownTitle(m)) + "</b>\n")
	if m.Batch {
		return telegramBatchHTML(m)
	}
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		fmt.Fprintf(&b, "\n<b>Status change</b>: %s → %s",
			telegramEscape(StatusLabel(it.FromStatus)), telegramEscape(StatusLabel(it.ToStatus)))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\n<b>Type</b>: " + telegramEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		b.WriteString("\n<b>Assets</b>: " + telegramEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		b.WriteString("\n<b>Summary</b>: " + telegramEscape(s))
	}
	if it.DetailURL != "" {
		b.WriteString("\n\n" + `<a href="` + telegramEscapeAttr(it.DetailURL) + `">View details</a>`)
	}
	html = TruncateHTML(b.String(), telegramTextLimit)
	assert.That(utf8.RuneCountInString(html) <= telegramTextLimit, "Telegram single HTML must fit rune limit")
	return html, 1
}

func telegramBatchHTML(m Message) (html string, kept int) {
	assert.That(m.Batch, "telegramBatchHTML requires a batch message")
	footer := ""
	if m.HomeURL != "" {
		footer = "\n\n" + `<a href="` + telegramEscapeAttr(m.HomeURL) + `">View all in the platform</a>`
	}
	kept = packItemCount(m.Items, telegramTextLimit, telegramReservedRunes, footer, telegramItemPacker{})
	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString("<b>" + telegramEscape(telegramBatchTitle(m, items, len(m.Items))) + "</b>")
	for i, it := range items {
		b.WriteString("\n" + telegramEscape(telegramBatchLine(it, i+1)))
	}
	b.WriteString(footer)
	html = TruncateHTML(b.String(), telegramTextLimit)
	assert.That(kept >= 0 && kept <= len(m.Items), "Telegram batch kept count must stay within item count")
	assert.That(utf8.RuneCountInString(html) <= telegramTextLimit, "Telegram batch HTML must fit rune limit")
	return html, kept
}

// telegramBatchLine renders one unescaped digest entry; callers apply HTML escapes.
func telegramBatchLine(it Item, idx int) string {
	assert.That(idx >= 1, "Telegram batch index must be 1-based")
	var line string
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		line = fmt.Sprintf("%d. %s · %s — %s", idx, SeverityLabel(it.Severity), it.Title(), a)
	} else {
		line = fmt.Sprintf("%d. %s · %s", idx, SeverityLabel(it.Severity), it.Title())
	}
	assert.That(line != "", "Telegram batch line must not be empty")
	return line
}

// telegramBatchTitle builds the digest title with total and remainder counts.
func telegramBatchTitle(m Message, items []Item, total int) string {
	assert.That(total >= len(items), "Telegram batch total must cover included items")
	title := fmt.Sprintf("Findings digest · %d total", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf(" (showing the first %d; the remaining %d will continue in the next message)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("Last %d minutes · %s", m.WindowMinutes, title)
	}
	assert.That(title != "", "Telegram batch title must not be empty")
	return title
}

// telegramEscape escapes &, <, and > for Telegram HTML parse mode.
func telegramEscape(s string) string {
	origLen := len(s)
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	assert.That(!strings.ContainsAny(s, "<>"), "escaped Telegram HTML must not contain angle brackets")
	assert.That(len(s) >= origLen, "escaped Telegram HTML must not shrink")
	return s
}

// telegramEscapeAttr escapes HTML text plus double quotes for href attributes.
func telegramEscapeAttr(s string) string {
	s = telegramEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	assert.That(!strings.Contains(s, "\""), "escaped Telegram attribute must not contain double quotes")
	assert.That(!strings.ContainsAny(s, "<>"), "escaped Telegram attribute must not contain angle brackets")
	return s
}
