package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func verifyBlockedReadsAndCaseKeys(
	t *testing.T,
	readTool, lsTool actool.CoreTool,
	tc *actool.ToolContext,
	taskBRoot, taskBSecret, outsideTmp, escapeLink string,
) {
	t.Helper()
	for _, blocked := range []string{taskBSecret, outsideTmp, "../../2/.tmp/b_secret.txt", escapeLink} {
		inBlocked := mustMarshalJSON(t, map[string]any{"file_path": blocked})
		res, err := readTool.Call(context.Background(), inBlocked, tc)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", blocked, err)
		}
		if !res.IsError || strings.Contains(res.Flatten(), "task-B-secret") || strings.Contains(res.Flatten(), "global-secret") {
			t.Fatalf("task A unexpectedly accessed %q: %s", blocked, res.Flatten())
		}
	}

	inLSB := mustMarshalJSON(t, map[string]any{"path": taskBRoot})
	res, err := lsTool.Call(context.Background(), inLSB, tc)
	if err != nil || !res.IsError {
		t.Fatalf("task A unexpectedly listed task B dir: %s %v", res.Flatten(), err)
	}

	// Case-variant JSON keys cannot escape the task workspace.
	for _, rawIn := range []string{
		`{"File_Path":` + jsonQuote(t, taskBSecret) + `}`,
		`{"FILE_PATH":` + jsonQuote(t, outsideTmp) + `}`,
		`{"file_path":"a.txt","File_Path":` + jsonQuote(t, taskBSecret) + `}`,
	} {
		res, err = readTool.Call(context.Background(), []byte(rawIn), tc)
		if err != nil || !res.IsError || strings.Contains(res.Flatten(), "task-B-secret") || strings.Contains(res.Flatten(), "global-secret") {
			t.Fatalf("case-variant Read unexpectedly succeeded for %s: %s %v", rawIn, res.Flatten(), err)
		}
	}
	res, err = lsTool.Call(context.Background(), []byte(`{"PATH":`+jsonQuote(t, taskBRoot)+`}`), tc)
	if err != nil || !res.IsError {
		t.Fatalf("case-variant LS unexpectedly succeeded: %s %v", res.Flatten(), err)
	}
}

func verifyDanglingSymlinkWritesBlocked(t *testing.T, writeTool actool.CoreTool, tc *actool.ToolContext, taskARun string) {
	t.Helper()
	// Write rejects broken file and directory symlinks that target outside the workspace.
	outsideTarget := filepath.Join(t.TempDir(), "pwned.txt")
	danglingFile := filepath.Join(taskARun, "dangling_out.txt")
	if err := os.Symlink(outsideTarget, danglingFile); err != nil {
		t.Fatal(err)
	}
	inDanglingFile := mustMarshalJSON(t, map[string]any{"file_path": "dangling_out.txt", "content": "escape"})
	res, err := writeTool.Call(context.Background(), inDanglingFile, tc)
	if err != nil || !res.IsError {
		t.Fatalf("Write through dangling file symlink should fail, got %s %v", res.Flatten(), err)
	}
	if _, statErr := os.Stat(outsideTarget); !os.IsNotExist(statErr) {
		t.Fatalf("outside target %s was created through dangling symlink", outsideTarget)
	}

	outsideDir := filepath.Join(t.TempDir(), "newdir")
	danglingDir := filepath.Join(taskARun, "dangling_dir")
	if linkErr := os.Symlink(outsideDir, danglingDir); linkErr != nil {
		t.Fatal(linkErr)
	}
	inDanglingDir := mustMarshalJSON(t, map[string]any{"file_path": "dangling_dir/pwned.txt", "content": "escape"})
	res, err = writeTool.Call(context.Background(), inDanglingDir, tc)
	if err != nil || !res.IsError {
		t.Fatalf("Write through dangling dir symlink should fail, got %s %v", res.Flatten(), err)
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("outside file was created through dangling directory symlink")
	}
}

func TestLocalFileToolsIsolateTaskAFromTaskBAndHostTmp(t *testing.T) {
	base := t.TempDir()
	taskARoot := ensureRunDir(base, 1, 0)
	taskARun := ensureRunDir(base, 1, 11)
	taskATmp := ensureTmpDir(taskARoot)

	taskBRoot := ensureRunDir(base, 2, 0)
	taskBTmp := ensureTmpDir(taskBRoot)

	if err := os.WriteFile(filepath.Join(taskARun, "a.txt"), []byte("task-A-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskATmp, "a_tmp.txt"), []byte("task-A-tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskBSecret := filepath.Join(taskBTmp, "b_secret.txt")
	if err := os.WriteFile(taskBSecret, []byte("task-B-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideTmp := filepath.Join(t.TempDir(), "global-tmp.txt")
	if err := os.WriteFile(outsideTmp, []byte("global-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(taskARun, "escape.txt")
	if err := os.Symlink(taskBSecret, escapeLink); err != nil {
		t.Fatal(err)
	}

	wrapped := wrapLocalFileTools(guardedDefaultTools(), taskARoot, "i11")
	byName := map[string]actool.CoreTool{}
	for _, tl := range wrapped {
		byName[tl.Name()] = tl
	}
	readTool, writeTool, lsTool := byName["Read"], byName["Write"], byName["LS"]
	if readTool == nil || writeTool == nil || lsTool == nil {
		t.Fatal("expected Read, Write, and LS tools")
	}

	tc := &actool.ToolContext{WorkingDir: taskARun}

	inOwn := mustMarshalJSON(t, map[string]any{"file_path": "a.txt"})
	res, err := readTool.Call(context.Background(), inOwn, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-ok") {
		t.Fatalf("task A failed reading own file: %s %v", res.Flatten(), err)
	}
	inOwnTmp := mustMarshalJSON(t, map[string]any{"file_path": filepath.Join(taskATmp, "a_tmp.txt")})
	res, err = readTool.Call(context.Background(), inOwnTmp, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-tmp") {
		t.Fatalf("task A failed reading own tmp file: %s %v", res.Flatten(), err)
	}
	inNewWrite := mustMarshalJSON(t, map[string]any{"file_path": "sub/new.txt", "content": "created-inside"})
	res, err = writeTool.Call(context.Background(), inNewWrite, tc)
	if err != nil || res.IsError {
		t.Fatalf("task A failed writing inside own dir: %s %v", res.Flatten(), err)
	}

	verifyBlockedReadsAndCaseKeys(t, readTool, lsTool, tc, taskBRoot, taskBSecret, outsideTmp, escapeLink)
	verifyDanglingSymlinkWritesBlocked(t, writeTool, tc, taskARun)
}

func jsonQuote(t *testing.T, s string) string {
	t.Helper()
	return string(mustMarshalJSON(t, s))
}
