package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxSymlinkHops = 40
	maxPathSteps   = 256
)

// ensureTmpDir creates a private temporary directory under root so local tools do not use /tmp.
func ensureTmpDir(root string) string {
	assert.That(root != "", "workspace root must not be empty")
	dir := filepath.Join(root, ".tmp")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("[agent] create temp dir %s: %v", dir, err)
	}
	assert.That(dir != "", "temp dir path must not be empty")
	return dir
}

// wrapLocalFileTools restricts built-in file tools to hostRoot in local mode.
func wrapLocalFileTools(tools []actool.CoreTool, hostRoot, defaultSubdir string) []actool.CoreTool {
	assert.That(hostRoot != "", "host root must not be empty")
	cleanRoot := filepath.Clean(hostRoot)
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		switch t.Name() {
		case "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep":
			out[i] = &confinedFileTool{
				CoreTool:      t,
				hostRoot:      cleanRoot,
				defaultSubdir: defaultSubdir,
			}
		default:
			out[i] = t
		}
	}
	assert.That(len(out) == len(tools), "wrapped tool count must match input")
	return out
}

type confinedFileTool struct {
	actool.CoreTool
	hostRoot      string
	defaultSubdir string
}

type pathRewrite struct {
	canon string
	val   string
}

func (c *confinedFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	assert.That(c != nil && c.CoreTool != nil, "confined file tool must wrap a tool")
	assert.That(ctx != nil, "tool call context must not be nil")
	rewritten, err := c.checkAndRewriteInput(in)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return c.CoreTool.Call(ctx, rewritten, tc)
}

func (c *confinedFileTool) checkAndRewriteInput(in json.RawMessage) (json.RawMessage, error) {
	assert.That(c != nil, "confined file tool must not be nil")
	if len(bytes.TrimSpace(in)) == 0 {
		return in, nil
	}
	var m map[string]any
	if err := json.Unmarshal(in, &m); err != nil {
		return nil, fmt.Errorf("invalid tool arguments: %w", err)
	}
	rewrites, err := c.collectPathRewrites(m)
	if err != nil || len(rewrites) == 0 {
		return in, err
	}
	for origKey, rw := range rewrites {
		if origKey != rw.canon {
			delete(m, origKey)
		}
		m[rw.canon] = rw.val
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode tool arguments: %w", err)
	}
	assert.That(len(out) > 0, "rewritten tool arguments must not be empty")
	return out, nil
}

func (c *confinedFileTool) collectPathRewrites(m map[string]any) (map[string]pathRewrite, error) {
	assert.That(c != nil && m != nil, "confined tool and argument map required")
	seenCanon := map[string]bool{}
	rewrites := map[string]pathRewrite{}
	for k, raw := range m {
		canon := canonicalPathParam(k)
		if canon == "" {
			continue
		}
		if seenCanon[canon] {
			return nil, fmt.Errorf("duplicate %s parameter", canon)
		}
		seenCanon[canon] = true
		if raw == nil {
			continue
		}
		strVal, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", canon)
		}
		if strings.TrimSpace(strVal) == "" {
			continue
		}
		resolved, allowed := resolveConfinedPath(c.hostRoot, c.defaultSubdir, strVal)
		if !allowed {
			return nil, fmt.Errorf("path %q is outside task workspace (%s)", strVal, c.hostRoot)
		}
		rewrites[k] = pathRewrite{canon: canon, val: resolved}
	}
	assert.That(len(rewrites) <= len(seenCanon), "rewrite count cannot exceed path params")
	return rewrites, nil
}

func canonicalPathParam(k string) string {
	switch {
	case strings.EqualFold(k, "file_path"):
		return "file_path"
	case strings.EqualFold(k, "path"):
		return "path"
	default:
		assert.That(!strings.EqualFold(k, "path") && !strings.EqualFold(k, "file_path"), "path param must match cases above")
		return ""
	}
}

// resolveConfinedPath resolves rawPath relative to hostRoot and checks that the
// resolved target stays inside hostRoot after symlink checks.
func resolveConfinedPath(hostRoot, defaultSubdir, rawPath string) (string, bool) {
	absRoot, err := filepath.Abs(hostRoot)
	if err != nil {
		return "", false
	}
	realRoot, err := evalPathWithTail(absRoot)
	if err != nil {
		return "", false
	}

	candidate := strings.TrimSpace(rawPath)
	if !filepath.IsAbs(candidate) {
		base := absRoot
		if strings.TrimSpace(defaultSubdir) != "" {
			base = filepath.Join(absRoot, defaultSubdir)
		}
		candidate = filepath.Join(base, candidate)
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", false
	}
	realCand, err := evalPathWithTail(absCand)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	assert.That(realCand != "", "allowed confined path must not be empty")
	assert.That(!strings.HasPrefix(rel, ".."), "allowed relative path must stay inside root")
	return realCand, true
}

// evalPathWithTail expands symlinks on the deepest ancestor of p that exists on
// disk and appends absent end path segments.
func evalPathWithTail(p string) (string, error) {
	assert.That(p != "", "path to evaluate must not be empty")
	cur := filepath.Clean(p)
	var tail []string
	hops := 0
	for step := 0; step < maxPathSteps; step++ {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			out := filepath.Clean(resolved)
			assert.That(out != "", "resolved path must not be empty")
			return out, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		nextCur, followed, hopErr := followDanglingSymlink(cur, tail, &hops, p)
		if hopErr != nil {
			return "", hopErr
		}
		if followed {
			tail = nil
			cur = nextCur
			continue
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return "", fmt.Errorf("path resolution exceeded %d steps for %q", maxPathSteps, p)
}

func isSymlinkPath(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func followDanglingSymlink(cur string, tail []string, hops *int, orig string) (next string, followed bool, err error) {
	assert.That(hops != nil, "symlink hop counter must not be nil")
	if !isSymlinkPath(cur) {
		return cur, false, nil
	}
	*hops++
	if *hops > maxSymlinkHops {
		return "", false, fmt.Errorf("too many symlink hops resolving %q", orig)
	}
	target, rerr := os.Readlink(cur)
	if rerr != nil {
		return "", false, rerr
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(cur), target)
	}
	for i := len(tail) - 1; i >= 0; i-- {
		target = filepath.Join(target, tail[i])
	}
	clean := filepath.Clean(target)
	assert.That(*hops <= maxSymlinkHops, "symlink hops must stay bounded")
	return clean, true, nil
}
