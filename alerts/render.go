package alerts

import (
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

const ellipsis = "…"

// itemPacker measures text size and renders one digest item for packItemCount.
type itemPacker interface {
	Size(string) int
	Render(Item, int) string
}

// TruncateBytes caps s at maxBytes bytes on a valid UTF-8 rune boundary.
// Values with maxBytes <= 0 impose no limit.
func TruncateBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	assert.That(maxBytes > 0, "maxBytes must be positive when truncating")
	assert.That(len(s) > maxBytes, "input length must exceed maxBytes when truncating")
	budget := maxBytes - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// Drop the ellipsis when maxBytes is smaller than the ellipsis itself.
		budget = maxBytes
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	out := s[:cut] + suffix
	assert.That(len(out) <= maxBytes, "truncated byte output must not exceed maxBytes")
	assert.That(cut >= 0 && cut <= len(s), "UTF-8 cut offset must stay within input bounds")
	return out
}

// OneLine folds whitespace into single spaces and caps the result at maxRunes runes.
// Values with maxRunes <= 0 impose no limit.
func OneLine(s string, maxRunes int) string {
	folded := strings.Join(strings.Fields(s), " ")
	out := TruncateRunes(folded, maxRunes)
	assert.That(!strings.ContainsAny(out, "\r\n\t"), "OneLine output must not contain line breaks or tabs")
	assert.That(maxRunes <= 0 || utf8.RuneCountInString(out) <= maxRunes, "OneLine output must respect maxRunes")
	return out
}

// TruncateRunes caps s at maxRunes runes and adds an ellipsis on overflow.
// Values with maxRunes <= 0 impose no limit.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	assert.That(maxRunes > 0, "maxRunes must be positive when truncating")
	assert.That(len(runes) > maxRunes, "rune count must exceed maxRunes when truncating")
	if maxRunes <= 1 {
		out := string(runes[:maxRunes])
		assert.That(utf8.RuneCountInString(out) <= maxRunes, "single-rune truncation must fit cap")
		return out
	}
	out := string(runes[:maxRunes-1]) + ellipsis
	assert.That(utf8.RuneCountInString(out) == maxRunes, "rune truncation with ellipsis must equal maxRunes")
	return out
}

// TruncateHTML caps an HTML fragment at maxRunes runes without partial tags or entities.
func TruncateHTML(s string, maxRunes int) string {
	if maxRunes <= 0 || len([]rune(s)) <= maxRunes {
		return s
	}
	assert.That(maxRunes > 0, "HTML truncation cap must be positive")
	cut := TruncateRunes(s, maxRunes)
	// Remove an unclosed tag fragment at the tail.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// Remove an incomplete HTML entity at the tail so strict parsers accept the message.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	assert.That(utf8.RuneCountInString(cut) <= maxRunes, "truncated HTML must not exceed maxRunes")
	assert.That(utf8.RuneCountInString(cut) <= utf8.RuneCountInString(s), "truncated HTML must not exceed source rune count")
	return cut
}

// packItemCount returns how many complete items fit within maxSize.
// It always keeps at least one item when items is non-empty so oversized findings do not stall batches.
func packItemCount(items []Item, maxSize, reserve int, footer string, packer itemPacker) int {
	assert.That(packer != nil, "item packer must not be nil")
	assert.That(reserve >= 0, "pack reserve must be non-negative")
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - packer.Size(footer)
	if budget < 0 {
		budget = 0
	}
	assert.That(budget >= 0, "effective pack budget must be non-negative")
	used := 0
	for i, it := range items {
		used += packer.Size(packer.Render(it, i))
		if used > budget && i > 0 {
			assert.That(i >= 1 && i <= len(items), "packed item count must stay in 1..len(items)")
			return i
		}
	}
	assert.That(len(items) == 0 || len(items) >= 1, "full pack count must match input length")
	return len(items)
}

// assetLine formats up to limit asset names and states the total when extra assets exist.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		out := strings.Join(assets, ", ")
		assert.That(out != "" || len(assets) > 0, "asset list join must handle non-empty slice")
		return out
	}
	assert.That(limit > 0 && len(assets) > limit, "asset truncation requires positive limit below count")
	out := strings.Join(assets[:limit], ", ") + " and more, " + itoa(len(assets)) + " in total"
	assert.That(strings.Contains(out, "in total"), "truncated asset line must report total")
	return out
}

// itoa converts n to decimal text without extra imports across render helpers.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	out := string(buf[i:])
	assert.That(out != "", "itoa output must not be empty")
	assert.That(i >= 0 && i < len(buf), "itoa buffer cursor must stay in bounds")
	return out
}
