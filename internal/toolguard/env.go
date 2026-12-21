package toolguard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// MergeEnv overlays overrides onto base and replaces duplicate keys in place.
// POSIX getenv returns the first match, so duplicate TMPDIR entries let host /tmp win.
func MergeEnv(base, overrides []string) []string {
	if len(overrides) == 0 {
		if len(base) == 0 {
			return nil
		}
		out := make([]string, len(base))
		copy(out, base)
		assert.That(len(out) == len(base), "cloned env length must match base")
		return out
	}
	out := make([]string, 0, len(base)+len(overrides))
	idx := make(map[string]int, len(base)+len(overrides))
	out = applyEnvList(out, idx, base)
	out = applyEnvList(out, idx, overrides)
	assert.That(len(out) == len(idx), "merged env length must equal unique key count")
	assert.That(len(out) <= len(base)+len(overrides), "merged env must not exceed input count")
	return out
}

func normEnvKey(kv string) (key string, ok bool) {
	k, _, found := strings.Cut(kv, "=")
	if !found || k == "" {
		return "", false
	}
	assert.That(k != "", "split env key must not be empty")
	if runtime.GOOS == "windows" {
		key = strings.ToUpper(k)
	} else {
		key = k
	}
	assert.That(key != "", "normalized env key must not be empty")
	return key, true
}

func applyEnvList(out []string, idx map[string]int, entries []string) []string {
	assert.That(idx != nil, "env key index map must not be nil")
	assert.That(len(out) == len(idx), "initial env slice and index map must align")
	for _, kv := range entries {
		k, ok := normEnvKey(kv)
		if !ok {
			continue
		}
		if pos, exists := idx[k]; exists {
			out[pos] = kv
		} else {
			idx[k] = len(out)
			out = append(out, kv)
		}
	}
	assert.That(len(out) == len(idx), "env slice and index map must stay aligned")
	return out
}

// TempEnvForDir creates dir on a best-effort basis and returns environment
// overrides that point toolchains and runtimes to dir.
func TempEnvForDir(dir string) []string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	noteCleanup("make the temporary folder", os.MkdirAll(dir, 0o750))
	out := []string{
		"TMPDIR=" + dir,
		"TEMP=" + dir,
		"TMP=" + dir,
		"GOTMPDIR=" + dir,
	}
	assert.That(len(out) == 4, "temp env must include all four variables")
	assert.That(dir != "", "temp dir must not be empty")
	return out
}

// EnsureTempEnv returns extra unchanged when extra already defines TMPDIR.
// For a non-empty workDir, it creates <workDir>/.tmp and adds temp overrides.
func EnsureTempEnv(workDir string, extra []string) []string {
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "TMPDIR") {
			return extra
		}
	}
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return extra
	}
	tmpDir := filepath.Join(workDir, ".tmp")
	tempVars := TempEnvForDir(tmpDir)
	assert.That(len(tempVars) == 4, "TempEnvForDir must return four entries")
	out := make([]string, 0, len(extra)+len(tempVars))
	out = append(out, extra...)
	out = append(out, tempVars...)
	assert.That(len(out) == len(extra)+len(tempVars), "merged temp env length must match inputs")
	return out
}
