package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/infrashift/lantern/internal/assert"
)

// DefaultFailLoopThreshold sets the consecutive identical failure count before
// FailLoopGuard blocks the next duplicate call.
const DefaultFailLoopThreshold = 3

// FailLoopGuard tracks repeated deterministic tool errors in one worker run
// so an agent cannot waste its turn budget on duplicate retries.
type FailLoopGuard struct {
	mu             sync.Mutex
	threshold      int
	lastTool       string
	lastInput      string
	lastErr        string
	streak         int
	lastErrClass   string
	errClassStreak int
}

// NewFailLoopGuard builds a guard with threshold (non-positive uses DefaultFailLoopThreshold).
func NewFailLoopGuard(threshold int) *FailLoopGuard {
	if threshold <= 0 {
		threshold = DefaultFailLoopThreshold
	}
	g := &FailLoopGuard{threshold: threshold}
	assert.That(g.threshold > 0, "fail-loop threshold must be positive")
	assert.That(g.streak == 0, "new fail-loop guard starts with zero streak")
	return g
}

// Check inspects a tool call before the harness runs it.
// Check blocks exact duplicate retries at threshold and same-class retries at threshold+1.
func (g *FailLoopGuard) Check(name string, input []byte) (tripped bool, reason string) {
	if g == nil {
		return false, ""
	}
	canonIn := canonicalToolJSON(input)
	g.mu.Lock()
	defer g.mu.Unlock()
	assert.That(g.threshold > 0, "fail-loop threshold must remain positive")
	assert.That(g.streak >= 0, "failure streak must be non-negative")
	assert.That(g.errClassStreak >= 0, "error class streak must be non-negative")
	if g.streak >= g.threshold && g.lastTool == name && g.lastInput == canonIn {
		return true, fmt.Sprintf(
			"[Repeated failure loop detected] %s already returned the same error %d times in a row for identical input. "+
				"This duplicate call was NOT executed. Change your parameters or approach, try a different technique, or write back what you observed.",
			name, g.streak,
		)
	}
	if g.errClassStreak >= g.threshold+1 && g.lastTool == name {
		return true, fmt.Sprintf(
			"[Repeated failure loop detected] %s failed %d consecutive times with the same error class across varying arguments. "+
				"This call was NOT executed. Switch to a different tool, inspect prerequisites, or record the blocker and finish.",
			name, g.errClassStreak,
		)
	}
	return false, ""
}

// Record updates failure streaks from a tool result.
// Any non-error result resets all failure counters.
func (g *FailLoopGuard) Record(name string, input, result []byte, isErr bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !isErr {
		g.lastTool, g.lastInput, g.lastErr, g.streak = "", "", "", 0
		g.lastErrClass, g.errClassStreak = "", 0
		assert.That(g.streak == 0, "success must reset exact streak")
		assert.That(g.errClassStreak == 0, "success must reset error class streak")
		return
	}
	canonIn := canonicalToolJSON(input)
	errHash := hashNormalizedError(result)
	errClass := hashErrorClass(result)
	if g.lastTool == name && g.lastErrClass == errClass {
		g.errClassStreak++
	} else {
		g.lastErrClass = errClass
		g.errClassStreak = 1
	}
	if g.lastTool == name && g.lastInput == canonIn && g.lastErr == errHash {
		g.streak++
		assert.That(g.streak > 1, "incremented streak must exceed one")
		return
	}
	g.lastTool = name
	g.lastInput = canonIn
	g.lastErr = errHash
	g.streak = 1
	assert.That(g.streak == 1, "recorded error must set exact streak to one")
	assert.That(g.errClassStreak >= 1, "recorded error must set positive error class streak")
}

func canonicalToolJSON(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return trimmed
	}
	// encoding/json sorts map keys deterministically.
	b, err := json.Marshal(v)
	if err != nil {
		return trimmed
	}
	out := string(b)
	assert.That(out != "", "canonical JSON of non-empty object must not be empty")
	assert.That(trimmed != "", "trimmed input must remain non-empty")
	return out
}

func hashNormalizedError(raw []byte) string {
	norm := strings.Join(strings.Fields(strings.TrimSpace(string(raw))), " ")
	sum := sha256.Sum256([]byte(norm))
	out := hex.EncodeToString(sum[:12])
	assert.That(len(out) == 24, "normalized error hash must be 24 hex chars")
	return out
}

func hashErrorClass(raw []byte) string {
	norm := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(string(raw))), " "))
	norm = replaceWordDigits(norm)
	if len(norm) > 160 {
		norm = norm[:160]
	}
	sum := sha256.Sum256([]byte(norm))
	out := hex.EncodeToString(sum[:12])
	assert.That(len(out) == 24, "error class hash must be 24 hex chars")
	assert.That(len(norm) <= 160, "normalized error class prefix must stay bounded")
	return out
}

// replaceWordDigits replaces standalone ASCII digit runs with "#".
func replaceWordDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if isASCIIDigit(s[i]) && (i == 0 || !isWordByte(s[i-1])) {
			j := i
			for j < len(s) && isASCIIDigit(s[j]) {
				j++
			}
			if j == len(s) || !isWordByte(s[j]) {
				b.WriteByte('#')
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	out := b.String()
	assert.That(len(out) <= len(s), "digit replacement cannot lengthen input")
	return out
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
