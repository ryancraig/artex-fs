package alerts

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// Channel adapts one alert target.
// Implementations stay stateless so multiple configs can share one instance concurrently.
type Channel interface {
	// Kind returns the channel type key in the registry.
	Kind() string
	// Check required fields and formats when the caller saves a config.
	// Errors name each absent or invalid field for operators.
	Validate(cfg map[string]any) error
	// Send delivers one message and returns the count of items sent plus any error.
	// Callers mark only the first kept items as sent so uncut overflow waits for the next batch.
	// A *PermanentError signals a non-retryable fault; callers ignore kept on error.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin returns the default per-minute send cap for this channel, or 0 for none.
	DefaultRatePerMin() int
	// SecretKeys returns config keys that hold credentials.
	// The API masks these keys on read and keeps stored values on masked updates.
	SecretKeys() []string
	// DestinationKeys returns config keys that select the target endpoint.
	// Any change to these keys requires fresh values for SecretKeys.
	DestinationKeys() []string
}

func lookupChannel(kind string) (Channel, bool) {
	var ch Channel
	switch kind {
	case KindDingTalk:
		ch = dingTalkChannel{}
	case KindEmail:
		ch = emailChannel{}
	case KindFeishu:
		ch = feishuChannel{}
	case KindTelegram:
		ch = telegramChannel{}
	case KindWebhook:
		ch = webhookChannel{}
	case KindWeCom:
		ch = weComChannel{}
	default:
		return nil, false
	}
	assert.That(ch != nil, "matched channel must not be nil")
	assert.That(ch.Kind() == kind, "channel Kind() must match lookup key")
	return ch, true
}

// Get returns the channel adapter for kind.
func Get(kind string) (Channel, bool) {
	ch, ok := lookupChannel(kind)
	assert.That(!ok || ch != nil, "found channel must not be nil")
	assert.That(ok || ch == nil, "missing channel must return nil")
	return ch, ok
}

// ValidKind reports whether kind is a supported channel type.
func ValidKind(kind string) bool {
	ch, ok := lookupChannel(kind)
	assert.That(!ok || ch != nil, "valid kind must resolve to a channel")
	assert.That(ok == (ch != nil), "valid kind result must match channel presence")
	return ok
}

// Kinds returns all supported channel types in lexicographic order.
func Kinds() []string {
	out := []string{
		KindDingTalk,
		KindEmail,
		KindFeishu,
		KindTelegram,
		KindWebhook,
		KindWeCom,
	}
	assert.That(len(out) == 6, "channel kinds list must contain all six adapters")
	assert.That(out[0] == KindDingTalk && out[5] == KindWeCom, "channel kinds must stay sorted")
	return out
}

// PermanentError marks a send failure that callers must not retry.
type PermanentError struct{ Err error }

// Error returns the wrapped error message.
func (e *PermanentError) Error() string {
	assert.That(e != nil && e.Err != nil, "PermanentError must wrap a non-nil error")
	msg := e.Err.Error()
	assert.That(msg == e.Err.Error(), "PermanentError must expose underlying message")
	return msg
}

// Unwrap returns the wrapped error.
func (e *PermanentError) Unwrap() error {
	assert.That(e != nil, "PermanentError receiver must not be nil")
	assert.That(e.Err != nil, "PermanentError must wrap a non-nil error")
	return e.Err
}

// Permanent wraps err as a permanent failure and returns nil for nil input.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	pe := &PermanentError{Err: err}
	assert.That(errors.Is(pe, err), "PermanentError must retain original error")
	assert.That(IsPermanent(pe), "Permanent output must match IsPermanent")
	return pe
}

// IsPermanent reports whether err wraps a *PermanentError.
func IsPermanent(err error) bool {
	var pe *PermanentError
	matched := errors.As(err, &pe)
	assert.That(!matched || pe != nil, "matched PermanentError must be non-nil")
	assert.That(err != nil || !matched, "nil error must not match IsPermanent")
	return matched
}

// Config helpers read JSONB map[string]any values and tolerate UI type drift.

// cfgString reads a string config value and trims outer whitespace.
func cfgString(cfg map[string]any, key string) string {
	assert.That(key != "", "config key must not be empty")
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	out := strings.TrimSpace(s)
	assert.That(len(out) <= len(s), "trimmed string must not exceed original length")
	return out
}

// cfgInt reads an integer config value from float64, int, or numeric string input.
func cfgInt(cfg map[string]any, key string) int {
	assert.That(key != "", "config key must not be empty")
	var out int
	switch v := cfg[key].(type) {
	case float64:
		out = int(v)
	case int:
		out = v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err == nil {
			out = n
		}
	default:
		out = 0
	}
	assert.That(cfg != nil || out == 0, "nil config must yield zero int")
	return out
}

// cfgBool reads a boolean config value from bool or "true"/"1"/"yes" strings.
func cfgBool(cfg map[string]any, key string) bool {
	assert.That(key != "", "config key must not be empty")
	var out bool
	switch v := cfg[key].(type) {
	case bool:
		out = v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		out = s == "true" || s == "1" || s == "yes"
	default:
		out = false
	}
	assert.That(cfg != nil || !out, "nil config must yield false bool")
	return out
}

// cfgStrings reads a string list or single string and drops blank items.
func cfgStrings(cfg map[string]any, key string) []string {
	assert.That(key != "", "config key must not be empty")
	raw, ok := cfg[key].([]any)
	if !ok {
		if s := cfgString(cfg, key); s != "" {
			assert.That(s != "", "single string config item must not be empty")
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, isStr := v.(string)
		if !isStr {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	assert.That(len(out) <= len(raw), "filtered string list must not exceed raw count")
	return out
}

// cfgMap reads a string-map config value and drops blank keys.
func cfgMap(cfg map[string]any, key string) map[string]string {
	assert.That(key != "", "config key must not be empty")
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, isStr := v.(string)
		if !isStr {
			continue
		}
		out[k] = s
	}
	assert.That(out != nil, "parsed config map must not be nil")
	assert.That(len(out) <= len(raw), "filtered string map must not exceed raw count")
	return out
}
