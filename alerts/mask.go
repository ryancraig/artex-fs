package alerts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// MaskedPrefix marks masked credential values echoed by the API.
// Update endpoints treat a string with this prefix as "keep the stored value".
const MaskedPrefix = "__masked__"

// MaskedValue masks secret and keeps only its last 6 bytes when longer than 6 bytes.
func MaskedValue(secret string) string {
	if len(secret) <= 6 {
		return MaskedPrefix
	}
	assert.That(len(secret) > 6, "tail hint requires secret longer than 6 bytes")
	out := MaskedPrefix + ":…" + secret[len(secret)-6:]
	assert.That(IsMasked(out), "MaskedValue output must match IsMasked")
	return out
}

// IsMasked reports whether v starts with MaskedPrefix.
func IsMasked(v string) bool {
	matched := strings.HasPrefix(v, MaskedPrefix)
	assert.That(!matched || len(v) >= len(MaskedPrefix), "masked value must be at least prefix length")
	assert.That(matched == strings.HasPrefix(v, MaskedPrefix), "IsMasked must match MaskedPrefix check")
	return matched
}

// MaskConfig returns a copy of cfg with channel secret keys masked.
// Unknown channel kinds return an empty map so raw credentials never leak.
func MaskConfig(kind string, cfg map[string]any) map[string]any {
	channel, ok := Get(kind)
	if !ok {
		return map[string]any{}
	}
	secrets := map[string]bool{}
	for _, k := range channel.SecretKeys() {
		secrets[k] = true
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if !secrets[k] {
			out[k] = v
			continue
		}
		// Mask non-string credential containers such as headers as a single sentinel.
		if s, isStr := v.(string); isStr {
			out[k] = MaskedValue(s)
			continue
		}
		out[k] = MaskedPrefix
	}
	assert.That(len(out) == len(cfg), "masked config must keep exact key count")
	assert.That(out != nil, "masked config must not be nil")
	return out
}

// ErrDestinationChangedWithoutCredentials reports a target change that omitted fresh credentials.
type ErrDestinationChangedWithoutCredentials struct {
	Changed []string // target keys that changed
	Missing []string // credential keys that lack an explicit new value
}

// Error formats an operator message with changed targets and absent credentials.
func (e *ErrDestinationChangedWithoutCredentials) Error() string {
	assert.That(e != nil, "ErrDestinationChangedWithoutCredentials receiver must not be nil")
	msg := "destination (" + strings.Join(e.Changed, ", ") + ") changed; re-enter the credential fields (" +
		strings.Join(e.Missing, ", ") + ") as well: provide a new value, or explicitly leave it empty if credentials are no longer needed; " +
		"the stored credentials are only valid for the old destination, and reusing them would hand them to the new one"
	assert.That(msg != "", "destination change error message must not be empty")
	return msg
}

// PrepareConfigUpdate merges new fields over stored fields and blocks credential reuse on target changes.
// Any change to a channel target key requires an explicit value or empty clear for every secret key.
func PrepareConfigUpdate(kind string, stored, incoming map[string]any) (map[string]any, error) {
	channel, ok := Get(kind)
	if !ok {
		return nil, fmt.Errorf("channel type %q is not registered", kind)
	}
	secrets := channel.SecretKeys()
	destinations := channel.DestinationKeys()

	// Check container secrets first so this guard also covers unchanged-target updates.
	if err := rejectMaskedInContainers(incoming, secrets); err != nil {
		return nil, err
	}
	changed := findChangedDestinations(destinations, stored, incoming)
	if len(changed) == 0 {
		out := MergeConfig(stored, incoming)
		assert.That(out != nil, "merged config must not be nil")
		return out, nil
	}
	missing := findMissingSecrets(secrets, incoming)
	if len(missing) > 0 {
		return nil, &ErrDestinationChangedWithoutCredentials{Changed: changed, Missing: missing}
	}
	out := MergeConfig(stored, incoming)
	assert.That(out != nil, "merged config after destination update must not be nil")
	return out, nil
}

func findChangedDestinations(destinations []string, stored, incoming map[string]any) []string {
	var changed []string
	for _, key := range destinations {
		assert.That(key != "", "destination key must not be empty")
		raw, present := incoming[key]
		if !present {
			continue
		}
		s, isStr := raw.(string)
		if isStr && IsMasked(s) {
			continue
		}
		if !sameConfigValue(raw, stored[key]) {
			changed = append(changed, key)
		}
	}
	assert.That(len(changed) <= len(destinations), "changed keys must not exceed destination keys")
	return changed
}

func findMissingSecrets(secrets []string, incoming map[string]any) []string {
	var missing []string
	for _, key := range secrets {
		assert.That(key != "", "secret key must not be empty")
		raw, present := incoming[key]
		if !present {
			missing = append(missing, key)
			continue
		}
		if s, isStr := raw.(string); isStr && IsMasked(s) {
			missing = append(missing, key)
		}
	}
	assert.That(len(missing) <= len(secrets), "missing secrets must not exceed secret keys")
	return missing
}

// rejectMaskedInContainers rejects submissions that embed MaskedPrefix inside non-string secret values.
func rejectMaskedInContainers(incoming map[string]any, secretKeys []string) error {
	assert.That(MaskedPrefix != "", "MaskedPrefix constant must not be empty")
	for _, key := range secretKeys {
		assert.That(key != "", "secret key must not be empty")
		raw, present := incoming[key]
		if !present {
			continue
		}
		if _, isStr := raw.(string); isStr {
			continue
		}
		encoded, err := json.Marshal(raw)
		if err != nil {
			continue
		}
		if strings.Contains(string(encoded), MaskedPrefix) {
			return fmt.Errorf("field %s contains the mask marker %q: this field can only be left empty as a whole to keep the stored value, or submitted as a whole with a new value; a mask placeholder cannot be embedded inside the structure",
				key, MaskedPrefix)
		}
	}
	return nil
}

// sameConfigValue reports whether two config values match across JSON numeric types and blank strings.
func sameConfigValue(a, b any) bool {
	if isBlankConfigValue(a) && isBlankConfigValue(b) {
		return true
	}
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	assert.That(len(ra) > 0, "first marshaled JSON value must not be empty")
	assert.That(len(rb) > 0, "second marshaled JSON value must not be empty")
	return bytes.Equal(ra, rb)
}

// isBlankConfigValue reports whether v is nil or a whitespace-only string.
func isBlankConfigValue(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	blank := ok && strings.TrimSpace(s) == ""
	assert.That(!blank || ok, "non-nil blank value must be a string")
	assert.That(!blank || strings.TrimSpace(s) == "", "blank string value must trim to empty")
	return blank
}

// MergeConfig overlays new fields onto stored fields.
// Masked strings keep stored values, blank strings delete keys, and other keys overwrite stored values.
func MergeConfig(stored, incoming map[string]any) map[string]any {
	out := make(map[string]any, len(stored)+len(incoming))
	for k, v := range stored {
		out[k] = v
	}
	for k, v := range incoming {
		if s, ok := v.(string); ok {
			if IsMasked(s) {
				continue
			}
			if strings.TrimSpace(s) == "" {
				delete(out, k)
				continue
			}
			out[k] = s
			continue
		}
		out[k] = v
	}
	assert.That(out != nil, "MergeConfig result must not be nil")
	assert.That(len(out) <= len(stored)+len(incoming), "merged config size must not exceed input union")
	return out
}
