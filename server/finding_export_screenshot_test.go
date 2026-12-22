package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The export copies files named by report Markdown, which agents write. Only
// image files inside a findings/screenshots directory of the data directory may
// leave through it.
func TestResolveExportScreenshotContainment(t *testing.T) {
	data := t.TempDir()
	write := func(rel string) string {
		t.Helper()
		path := filepath.Join(data, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	archived := write("tasks/7/findings/screenshots/finding-1-step-1.png")
	session := write("sessions/conv-3/findings/screenshots/finding-1-step-2.png")
	caKey := write("traffic/_ca/ca-key.pem")
	transcript := write("transcripts/7/run.jsonl")
	otherPNG := write("tasks/8/notes/diagram.png")
	scriptInShots := write("tasks/7/findings/screenshots/run.sh")
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	allowed := map[string]string{
		archived:                  archived,
		"workspace://" + archived: archived,
		"file://" + archived:      archived,
		"findings/screenshots/finding-1-step-2.png": session,
	}
	for raw, want := range allowed {
		got, ok := resolveExportScreenshot(data, raw)
		wantResolved, err := filepath.EvalSymlinks(want)
		if err != nil {
			t.Fatal(err)
		}
		if !ok || got != wantResolved {
			t.Errorf("%q: got (%q, %v), want %q", raw, got, ok, wantResolved)
		}
	}

	refused := []string{
		caKey, transcript, otherPNG, scriptInShots, outside,
		filepath.Join(data, "tasks", "7", "findings", "screenshots"),
		filepath.Join(data, "tasks", "7", "findings", "screenshots", "..", "..", "..", "..", "traffic", "_ca", "ca-key.pem"),
		"findings/screenshots/*.png",
		"findings/screenshots/finding-1-step-[0-9].png",
		"findings/screenshots/../../../traffic/_ca/ca-key.pem",
		"traffic/_ca/ca-key.pem",
		"",
	}
	for _, raw := range refused {
		if got, ok := resolveExportScreenshot(data, raw); ok {
			t.Errorf("%q must be refused, got %q", raw, got)
		}
	}

	if runtime.GOOS == "windows" {
		return // Windows needs a privilege to create symbolic links
	}
	// A link with an image name must not smuggle another file out.
	link := filepath.Join(data, "tasks", "7", "findings", "screenshots", "finding-1-step-9.png")
	if err := os.Symlink(caKey, link); err != nil {
		t.Fatal(err)
	}
	if got, ok := resolveExportScreenshot(data, link); ok {
		t.Errorf("symbolic link to %q must be refused, got %q", caKey, got)
	}
	sessionLink := filepath.Join(data, "sessions", "conv-3", "findings", "screenshots", "finding-1-step-8.png")
	if err := os.Symlink(outside, sessionLink); err != nil {
		t.Fatal(err)
	}
	if got, ok := resolveExportScreenshot(data, "findings/screenshots/finding-1-step-8.png"); ok {
		t.Errorf("symbolic link out of the data directory must be refused, got %q", got)
	}
}
