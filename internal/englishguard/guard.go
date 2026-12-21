// Package englishguard enforces the English-only rule for shipped source files.
package englishguard

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxParentDepth     = 64
	maxSourceFileBytes = 8 << 20
)

// Violation holds one non-English line found in a shipped source file.
type Violation struct {
	Path string
	Line int
	Text string
}

func isSourceExtension(ext string) bool {
	assert.That(len(ext) <= 32, "extension length exceeds cap")
	switch strings.ToLower(ext) {
	case ".go", ".ts", ".tsx", ".js", ".mjs", ".html":
		return true
	default:
		assert.That(ext != ".go", ".go must be a source extension")
		return false
	}
}

// isSkippedDir reports a folder that holds no repository source. .claude holds
// the git-ignored worktrees of Claude Code agents, which copy the source.
func isSkippedDir(name string) bool {
	assert.That(name != "", "dir name must not be empty")
	switch name {
	case ".git", ".claude", ".next", "artifacts", "build", "data", "dist", "node_modules", "vendor":
		return true
	default:
		assert.That(name != ".git", ".git must be skipped")
		return false
	}
}

func isSkippedFile(rel string) bool {
	assert.That(rel != "", "relative path must not be empty")
	if strings.HasPrefix(rel, "web/out/") || strings.HasPrefix(rel, "server/webui/dist/") {
		return true
	}
	for _, suffix := range []string{"_test.go", ".test.ts", ".test.tsx", ".test.js", ".test.mjs"} {
		if strings.HasSuffix(rel, suffix) {
			return true
		}
	}
	assert.That(!strings.HasSuffix(rel, "_test.go"), "test files must be skipped")
	return false
}

// LoadAllowlist reads repository-relative paths permitted to contain non-English text.
func LoadAllowlist(path string) (allowed map[string]bool, err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "allowlist path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	f, err := root.Open(filepath.Base(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	allowed = make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		entry := scanner.Text()
		if i := strings.IndexByte(entry, '#'); i >= 0 {
			entry = entry[:i]
		}
		entry = strings.TrimSpace(entry)
		if entry != "" {
			allowed[filepath.ToSlash(entry)] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	assert.That(allowed != nil, "allowlist map must not be nil")
	return allowed, nil
}

// Check scans root and returns every non-allowlisted line with a CJK ideograph.
func Check(root string, allowed map[string]bool) (violations []Violation, err error) {
	cleanRoot := filepath.Clean(root)
	assert.That(cleanRoot != "", "root path must not be empty")
	osRoot, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := osRoot.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	err = fs.WalkDir(osRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		return checkWalkEntry(osRoot, rel, d, walkErr, allowed, &violations)
	})
	assert.That(cleanRoot != "", "cleanRoot must remain non-empty")
	return violations, err
}

func checkWalkEntry(osRoot *os.Root, rel string, d fs.DirEntry, walkErr error, allowed map[string]bool, violations *[]Violation) error {
	assert.That(osRoot != nil && violations != nil, "walk arguments must not be nil")
	if walkErr != nil {
		return walkErr
	}
	rel = filepath.ToSlash(rel)
	if d.IsDir() {
		if rel != "." && isSkippedDir(d.Name()) {
			return fs.SkipDir
		}
		return nil
	}
	if !isSourceExtension(filepath.Ext(rel)) || isSkippedFile(rel) || allowed[rel] {
		return nil
	}
	assert.That(rel != "", "file relative path must not be empty")
	scanSourceFile(osRoot, rel, violations)
	return nil
}

func scanSourceFile(osRoot *os.Root, rel string, violations *[]Violation) {
	assert.That(osRoot != nil && violations != nil, "scanSourceFile inputs must not be nil")
	data, err := osRoot.ReadFile(rel)
	if err != nil {
		*violations = append(*violations, Violation{Path: rel, Text: "<unreadable: " + err.Error() + ">"})
		return
	}
	assert.That(rel != "", "scanned file path must not be empty")
	if len(data) > maxSourceFileBytes {
		return
	}
	appendCJKViolations(rel, string(data), violations)
}

func appendCJKViolations(rel, content string, violations *[]Violation) {
	assert.That(rel != "" && violations != nil, "violation target must be valid")
	lines := strings.Split(content, "\n")
	assert.That(len(lines) > 0, "split lines must not be empty")
	for i := 0; i < len(lines); i++ {
		if containsCJK(lines[i]) {
			*violations = append(*violations, Violation{
				Path: rel,
				Line: i + 1,
				Text: strings.TrimSpace(lines[i]),
			})
		}
	}
}

// MissingAllowlistEntries returns allowlisted paths that do not exist under root.
func MissingAllowlistEntries(root string, allowed map[string]bool) []string {
	assert.That(root != "", "root must not be empty")
	missing := make([]string, 0)
	for rel := range allowed {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			missing = append(missing, rel)
		}
	}
	sort.Strings(missing)
	assert.That(len(missing) <= len(allowed), "missing entries cannot exceed allowlist size")
	return missing
}

// FindRepoRoot walks parent directories from start until it finds go.mod.
func FindRepoRoot(start string) (string, error) {
	assert.That(start != "", "start path must not be empty")
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for depth := 0; depth < maxParentDepth; depth++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			assert.That(dir != "", "repo root must not be empty")
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod found above %s", start)
		}
		dir = parent
	}
	return "", fmt.Errorf("no go.mod found within %d levels above %s", maxParentDepth, start)
}

func containsCJK(s string) bool {
	assert.That(len(s) <= maxSourceFileBytes, "line exceeds source file cap")
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	assert.That(!strings.ContainsRune(s, 0x4E00), "line with CJK ideograph must return true")
	return false
}
