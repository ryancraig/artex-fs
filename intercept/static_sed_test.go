package intercept

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runNativeSedCase(t *testing.T, idx int, source string) string {
	t.Helper()
	var cmd *exec.Cmd
	switch idx {
	case 0:
		cmd = exec.CommandContext(t.Context(), "sed", "s#probe2_results.txt#probe3_results.txt#; s#bodies2/#bodies3/#")
	case 1:
		cmd = exec.CommandContext(t.Context(), "sed", "s/a.b/MATCH/")
	case 2:
		cmd = exec.CommandContext(t.Context(), "sed", "s/a.b/MATCH/g")
	case 3:
		cmd = exec.CommandContext(t.Context(), "sed", "s/a\\.b/LITERAL/")
	default:
		cmd = exec.CommandContext(t.Context(), "sed", "s#bodies2/#$literal/#")
	}
	cmd.Stdin = strings.NewReader(source)
	want, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(want)
}

func TestStaticSedSnapshotsMatchNativeSed(t *testing.T) {
	dir := t.TempDir()
	source := "probe2_results.txt probe2_results.txt\nbodies2/a\naXb a.b\n"
	path := filepath.Join(dir, "old.sh")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	programs := []string{
		"s#probe2_results.txt#probe3_results.txt#; s#bodies2/#bodies3/#",
		"s/a.b/MATCH/",
		"s/a.b/MATCH/g",
		"s/a\\.b/LITERAL/",
		"s#bodies2/#$literal/#",
	}
	for idx, program := range programs {
		t.Run(program, func(t *testing.T) {
			want := runNativeSedCase(t, idx, source)
			in := reviewCommandForTest(t, dir, "sed '"+program+"' old.sh > new.sh; bash new.sh")
			if in.ScriptCaptureStatus != "complete" || len(in.Scripts) != 1 || in.Scripts[0].Content != want || in.Scripts[0].Source != "command" {
				t.Fatalf("snapshot differs from sed: %+v want=%q", in, want)
			}
		})
	}
	if mustReadDirFile(t, dir, "old.sh") != source {
		t.Fatal("source mutated")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.sh")); !os.IsNotExist(err) {
		t.Fatal("analysis wrote the generated script")
	}
}

func TestStaticSedRejectsOpaqueOrUnsafeLayouts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "old.sh"), []byte("echo a a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"python3 -c 'open(\"old.sh\",\"w\").write(\"changed\")'; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"rm old.sh; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"sed -i 's/a/changed/' old.sh; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"change(){ cd /unknown; }; change; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"cd(){ echo shadowed; }; cd /unknown; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"sed 's/a/echo hidden/e' old.sh > new.sh; bash new.sh",
		"sed 's/a/b/p' old.sh > new.sh; bash new.sh",
		"sed 's/a/b/w extra' old.sh > new.sh; bash new.sh",
		"sed 's/a/&/' old.sh > new.sh; bash new.sh",
		"sed -n 's/a/b/' old.sh > new.sh; bash new.sh",
		"sed 's/a/b/' old.sh >> new.sh; bash new.sh",
		"sed 's/a/b/' old.sh > old.sh; bash old.sh",
		"sed 's/a/b/' old.sh > new.sh 2>&1; bash new.sh",
		"sed 's/a/b/' missing.sh > new.sh; bash new.sh",
		"PATH=/unexpected; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"env PATH=/unexpected sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"sed(){ echo hidden; }; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"alias sed='echo hidden'; sed 's/a/b/' old.sh > new.sh; bash new.sh",
		"eval 'sed(){ echo hidden; }'; sed 's/a/b/' old.sh > new.sh; bash new.sh",
	} {
		if in := reviewCommandForTest(t, dir, command); in.ScriptCaptureStatus != "incomplete" {
			t.Fatalf("opaque transformation accepted: %s %+v", command, in)
		}
	}
	link := filepath.Join(dir, "alias.sh")
	if err := os.Link(filepath.Join(dir, "old.sh"), link); err != nil {
		t.Fatal(err)
	}
	if in := reviewCommandForTest(t, dir, "sed 's/a/b/' old.sh > alias.sh; bash alias.sh"); in.ScriptCaptureStatus != "incomplete" {
		t.Fatal("hardlink alias ignored")
	}
	for _, content := range []string{"no final newline", "echo 中文\n"} {
		if err := os.WriteFile(filepath.Join(dir, "old.sh"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if in := reviewCommandForTest(t, dir, "sed 's/a/b/' old.sh > new.sh; bash new.sh"); in.ScriptCaptureStatus != "incomplete" {
			t.Fatal("ambiguous locale/newline accepted")
		}
	}
}

func TestStaticSedGeneratedInputAndBounds(t *testing.T) {
	dir := t.TempDir()
	in := reviewCommandForTest(t, dir, "cat > old.sh <<'SH'\necho old\nSH\nsed 's/old/new/' old.sh > new.sh; bash new.sh")
	if in.ScriptCaptureStatus != "complete" || in.Scripts[0].Content != "echo new\n" {
		t.Fatalf("known virtual input ignored: %+v", in)
	}
	in = reviewCommandForTest(t, dir, "cat > old.sh <<'SH'\necho old\nSH\nsed 's/old/next/' old.sh > next.sh; sed 's/next/final/' next.sh > final.sh; bash final.sh")
	if in.ScriptCaptureStatus != "complete" || in.Scripts[0].Content != "echo final\n" {
		t.Fatalf("known transform chain lost: %+v", in)
	}
	subs, ok := parseStaticSed("s/a/" + strings.Repeat("b", 4096) + "/g")
	if !ok {
		t.Fatal("fixture rejected")
	}
	if _, ok := applyStaticSed(strings.Repeat("a", 1024)+"\n", subs); ok {
		t.Fatal("unbounded expansion accepted")
	}
	if _, ok := parseStaticSed(strings.Repeat("s/a/b/;", 33)); ok {
		t.Fatal("unbounded substitution list accepted")
	}
}

func TestStaticSedPrefixAnalysisBound(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "old.sh"), []byte("echo old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := strings.Repeat("echo harmless; ", 2000) + "sed 's/old/new/' old.sh > new.sh; bash new.sh"
	if in := reviewCommandForTest(t, dir, command); in.ScriptCaptureStatus != "incomplete" {
		t.Fatal("unbounded prefix analysis accepted")
	}
}

func TestTrustedSystemUtilityRejectsShadowedPath(t *testing.T) {
	if !trustedSystemUtility("cat", "cat") {
		t.Fatal("expected system cat to be trusted")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "cat")
	writeTestExecFixture(t, fake, []byte("#!/bin/sh\necho hijacked\n"))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if trustedSystemUtility("cat", "cat") {
		t.Fatal("shadowed cat in PATH must not be trusted")
	}
}
