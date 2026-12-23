package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// maxPolicyFileBytes is the largest policy file that Lantern reads.
const maxPolicyFileBytes = 64 << 10

// readPolicyFile reads the policy file at path inside its folder. It refuses a
// file that is larger than maxPolicyFileBytes.
func readPolicyFile(path string) (raw []byte, info os.FileInfo, err error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, nil, fmt.Errorf("open the folder of %s: %w", clean, err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	base := filepath.Base(clean)
	info, err = root.Stat(base)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", clean, err)
	}
	if info.Size() > maxPolicyFileBytes {
		return nil, nil, fmt.Errorf("%s has more than %d bytes", clean, maxPolicyFileBytes)
	}
	raw, err = root.ReadFile(base)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", clean, err)
	}
	assert.That(len(raw) <= maxPolicyFileBytes, "a policy file stays inside its size limit")
	return raw, info, nil
}

// policyFile keeps the content of the policy file that an environment
// variable names. It reads the file again only when the path, the size or the
// time of the last change is different. The zero value is ready to use.
type policyFile struct {
	mu     sync.Mutex
	path   string
	mod    time.Time
	size   int64
	loaded bool
	raw    []byte
}

// read returns the file content, and whether it changed since the last read.
// With env unset it returns no content.
func (f *policyFile) read(env string) (raw []byte, changed bool, err error) {
	assert.That(f != nil && env != "", "a policy file has an environment variable")
	path := strings.TrimSpace(os.Getenv(env))
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "" {
		changed = !f.loaded || f.path != ""
		f.path, f.raw, f.loaded = "", nil, true
		return nil, changed, nil
	}
	raw, info, err := readPolicyFile(path)
	if err != nil {
		return nil, false, err
	}
	if f.loaded && f.path == path && f.mod.Equal(info.ModTime()) && f.size == info.Size() {
		return f.raw, false, nil
	}
	f.path, f.mod, f.size, f.raw, f.loaded = path, info.ModTime(), info.Size(), raw, true
	assert.That(f.loaded, "the policy file holds content")
	return raw, true, nil
}
