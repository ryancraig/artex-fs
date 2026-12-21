package englishguard

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// brandHistory lists the files that name the upstream projects on purpose.
func brandHistory() []string {
	return []string{
		"LICENSE", "NOTICE.md", "UPSTREAM.md", "README.upstream.md", "CHANGELOG.md", "audit/",
		"README.md", "SECURITY.md",
		"internal/englishguard/brand_test.go",
		".okfw/decisions/adr-0001-", ".okfw/decisions/adr-0004-",
		".okfw/security/security-and-hardening-register-",
	}
}

// TestRepositoryHasNoUpstreamBrand fails when a tracked file outside the
// history files has the name of an upstream project.
func TestRepositoryHasNoUpstreamBrand(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git is not available")
	}
	out, err := exec.CommandContext(t.Context(), "git", "-C", root, "ls-files", "-z").Output() //nolint:gosec // root is the path of this repository.
	if err != nil {
		t.Skipf("not a git work tree: %v", err)
	}
	brand := regexp.MustCompile(`(?i)artex|failsafe-security|FailSafe ARTEX|getfailsafe`)
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if hasAnyPrefix(rel, brandHistory()) {
			continue
		}
		if brand.MatchString(rel) {
			t.Errorf("%s: the file name has an upstream brand", rel)
		}
		data, readErr := readTracked(filepath.Join(root, filepath.FromSlash(rel)))
		if readErr != nil {
			continue // A deleted file stays in the index until the commit.
		}
		for i, line := range strings.Split(string(data), "\n") {
			if brand.MatchString(line) {
				t.Errorf("%s:%d: upstream brand", rel, i+1)
			}
		}
	}
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
