package intercept

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

type staticSedSubstitution struct {
	pattern     *regexp.Regexp
	replacement string
	global      bool
}

// parseStaticSed parses a small ASCII sed subset without subprocesses or sed e/w commands.
func parseStaticSed(program string) ([]staticSedSubstitution, bool) {
	if len(program) > 8192 || !asciiText(program) {
		return nil, false
	}
	var subs []staticSedSubstitution
	for program = strings.TrimSpace(program); program != ""; program = strings.TrimSpace(program) {
		if len(subs) >= 32 {
			return nil, false
		}
		sub, rest, ok := parseOneStaticSedSub(program)
		if !ok {
			return nil, false
		}
		subs = append(subs, sub)
		program = rest
	}
	assert.That(len(subs) <= 32, "static sed substitution count must stay bounded")
	assert.That(len(subs) == 0 || subs[0].pattern != nil, "parsed substitution must carry regex")
	return subs, len(subs) > 0
}

func parseOneStaticSedSub(program string) (staticSedSubstitution, string, bool) {
	if len(program) < 3 || program[0] != 's' || !strings.ContainsRune("/#|@%:", rune(program[1])) {
		return staticSedSubstitution{}, "", false
	}
	delim := program[1]
	pat, rest, ok := parseStaticSedPattern(program[2:], delim)
	if !ok {
		return staticSedSubstitution{}, "", false
	}
	end := strings.IndexByte(rest, delim)
	if end < 0 || end > 4096 {
		return staticSedSubstitution{}, "", false
	}
	replacement := rest[:end]
	rest = rest[end+1:]
	if strings.ContainsAny(replacement, "\\&\n\r") {
		return staticSedSubstitution{}, "", false
	}
	global := strings.HasPrefix(rest, "g")
	if global {
		rest = rest[1:]
	}
	rest = strings.TrimSpace(rest)
	if rest != "" {
		if rest[0] != ';' {
			return staticSedSubstitution{}, "", false
		}
		rest = rest[1:]
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return staticSedSubstitution{}, "", false
	}
	assert.That(re != nil && pat != "", "compiled sed pattern must not be nil")
	assert.That(len(replacement) <= 4096, "sed replacement must stay bounded")
	return staticSedSubstitution{pattern: re, replacement: replacement, global: global}, rest, true
}

func parseStaticSedPattern(program string, delim byte) (patternOut, rest string, ok bool) {
	var pattern strings.Builder
	closed := false
	for program != "" {
		c := program[0]
		program = program[1:]
		if c == delim {
			closed = true
			break
		}
		if !appendStaticSedPatternChar(&pattern, c, &program, delim) {
			return "", "", false
		}
	}
	if !closed || pattern.Len() == 0 || pattern.Len() > 4096 {
		return "", "", false
	}
	out := pattern.String()
	assert.That(out != "" && len(out) <= 4096, "parsed sed pattern must be non-empty and bounded")
	assert.That(closed, "parsed sed pattern must see closing delimiter")
	return out, program, true
}

func appendStaticSedPatternChar(pattern *strings.Builder, c byte, rest *string, delim byte) bool {
	assert.That(pattern != nil && rest != nil, "pattern builder and rest pointer required")
	if c == '\\' {
		if *rest == "" || ((*rest)[0] != '.' && (*rest)[0] != delim) {
			return false
		}
		pattern.WriteString(regexp.QuoteMeta((*rest)[:1]))
		*rest = (*rest)[1:]
		return true
	}
	if c == '.' {
		pattern.WriteByte('.')
		return true
	}
	if strings.ContainsRune("*[]^$\\", rune(c)) || c < ' ' {
		return false
	}
	pattern.WriteString(regexp.QuoteMeta(string(c)))
	assert.That(pattern.Len() > 0, "pattern builder must advance")
	return true
}

func asciiText(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] == 0 || text[i] >= 128 {
			return false
		}
	}
	return true
}

func appendBoundedSed(out *strings.Builder, s string) bool {
	assert.That(out != nil, "output builder must not be nil")
	if out.Len()+len(s) > maxReviewScriptBytes {
		return false
	}
	out.WriteString(s)
	assert.That(out.Len() <= maxReviewScriptBytes, "sed output must stay within byte limit")
	return true
}

func applyStaticSedLine(out *strings.Builder, line string, sub staticSedSubstitution) bool {
	assert.That(out != nil && sub.pattern != nil, "builder and sed pattern required")
	for steps := len(line) + 1; steps > 0; steps-- {
		loc := sub.pattern.FindStringIndex(line)
		if loc == nil {
			return appendBoundedSed(out, line)
		}
		if !appendBoundedSed(out, line[:loc[0]]) || !appendBoundedSed(out, sub.replacement) {
			return false
		}
		if loc[1] == 0 {
			return false
		}
		line = line[loc[1]:]
		if !sub.global {
			return appendBoundedSed(out, line)
		}
	}
	assert.That(out.Len() <= maxReviewScriptBytes, "sed line output must stay bounded")
	return false
}

func applyStaticSed(content string, subs []staticSedSubstitution) (string, bool) {
	// Reject unterminated lines because GNU and BSD sed handle them differently.
	if !asciiText(content) || (content != "" && !strings.HasSuffix(content, "\n")) {
		return "", false
	}
	for _, sub := range subs {
		var out strings.Builder
		for _, line := range strings.SplitAfter(content, "\n") {
			if !applyStaticSedLine(&out, line, sub) {
				return "", false
			}
		}
		content = out.String()
	}
	assert.That(len(content) <= maxReviewScriptBytes, "sed result must stay within byte limit")
	assert.That(asciiText(content), "sed result must stay ASCII")
	return content, true
}

func trustedSystemUtility(name, base string) bool {
	found, err := exec.LookPath(name)
	if err != nil {
		return false
	}
	found = filepath.Clean(found)
	if found != "/bin/"+base && found != "/usr/bin/"+base {
		return false
	}
	resolved, err := filepath.EvalSymlinks(found)
	if err != nil {
		return false
	}
	resolved = filepath.Clean(resolved)
	inSystemDir := false
	for _, prefix := range []string{"/bin/", "/usr/bin/", "/usr/lib/", "/usr/libexec/"} {
		if strings.HasPrefix(resolved, prefix) {
			inSystemDir = true
			break
		}
	}
	assert.That(base != "", "utility base name must not be empty")
	assert.That(found != "", "resolved utility path must not be empty")
	return inSystemDir && nativeInterpreterFile(resolved)
}

func resolveStaticSedSource(stmt *syntax.Stmt, dir, sourceArg, target string) (string, bool) {
	assert.That(stmt != nil, "statement must not be nil")
	source := sourceArg
	if !filepath.IsAbs(source) {
		source = filepath.Join(dir, source)
	}
	source = filepath.Clean(source)
	// Reject self-overwrite because shell redirects truncate target before sed reads input.
	if source == target {
		return "", false
	}
	a, ae := os.Stat(source)
	b, be := os.Stat(target)
	if ae == nil && be == nil && os.SameFile(a, b) {
		return "", false
	}
	for _, r := range stmt.Redirs {
		if r.Op == syntax.DplOut || r.Op == syntax.RdrAll {
			return "", false
		}
	}
	assert.That(source != "" && source != target, "sed source must differ from target")
	return source, true
}

func loadStaticSedInput(source string, generated map[string]scriptReference) (content, problem string, ok bool) {
	if ref, ok := generated[source]; ok {
		if !ref.inline || ref.problem != "" {
			return "", "", false
		}
		assert.That(ref.inline, "generated sed input must be inline")
		return ref.content, "", true
	}
	if !filepath.IsAbs(source) {
		return "", "", false
	}
	raw, err := readScript(source)
	if err != nil {
		return "", "cannot read the original script of the fixed substitution: " + err.Error(), false
	}
	assert.That(len(raw) <= maxReviewScriptBytes+1, "loaded sed input must stay bounded")
	return string(raw), "", true
}

func generatedSedSnapshot(stmt *syntax.Stmt, args []*syntax.Word, dir, target string, generated map[string]scriptReference) (result, problem string, applied bool) {
	assert.That(stmt != nil, "statement must not be nil")
	if len(args) != 3 {
		return "", "", false
	}
	name, known := staticCommandName(args[0])
	if !known || (name != "sed" && name != "/bin/sed" && name != "/usr/bin/sed") || !trustedSystemUtility(name, "sed") {
		return "", "", false
	}
	program, known := staticWord(args[1])
	if !known {
		return "", "", false
	}
	subs, known := parseStaticSed(program)
	if !known {
		return "", "", false
	}
	sourceArg, known := staticWord(args[2])
	if !known || sourceArg == "" || strings.HasPrefix(sourceArg, "-") {
		return "", "", false
	}
	source, ok := resolveStaticSedSource(stmt, dir, sourceArg, target)
	if !ok {
		return "", "", false
	}
	content, problem, ok := loadStaticSedInput(source, generated)
	if !ok {
		return "", problem, false
	}
	result, applied = applyStaticSed(content, subs)
	assert.That(!applied || len(result) <= maxReviewScriptBytes, "sed snapshot must stay within limit")
	return result, "", applied
}

func staticSedCommandUnshadowed(tree *syntax.File) bool {
	assert.That(tree != nil, "syntax tree must not be nil")
	safe := true
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value == "PATH" {
				safe = false
			}
		case *syntax.FuncDecl:
			if n.Name.Value == "sed" {
				safe = false
			}
		case *syntax.CallExpr:
			if !sedCallUnshadowed(n) {
				safe = false
			}
		}
		return safe
	})
	assert.That(tree != nil, "syntax tree stayed valid")
	return safe
}

func sedCallUnshadowed(call *syntax.CallExpr) bool {
	assert.That(call != nil, "call expression must not be nil")
	if len(call.Args) == 0 {
		return true
	}
	for _, word := range call.Args {
		if value, known := staticWord(word); known && (strings.HasPrefix(value, "PATH=") || filepath.Base(value) == "sudo") {
			return false
		}
	}
	_, name, known := unwrapScriptCall(call.Args)
	if !known {
		return false
	}
	switch name {
	case "eval", "alias", "source", ".":
		return false
	}
	assert.That(name != "", "unwrapped sed check command name must not be empty")
	return true
}

// staticSedPrefixKnown checks that statements before target do not mutate inputs or PATH.
func staticSedPrefixKnown(tree *syntax.File, target *syntax.Stmt, remaining *int) bool {
	assert.That(tree != nil && target != nil && remaining != nil, "tree, target, and budget required")
	if *remaining <= 0 {
		return false
	}
	safe := true
	functions := map[string]bool{}
	syntax.Walk(tree, func(node syntax.Node) bool {
		if node == nil {
			return true
		}
		if *remaining <= 0 {
			safe = false
			return false
		}
		*remaining--
		if !safe || node.Pos().After(target.Pos()) {
			return false
		}
		return checkSedPrefixNode(node, target, functions, &safe)
	})
	assert.That(*remaining >= 0, "remaining sed prefix budget must stay non-negative")
	return safe
}

func checkSedPrefixNode(node syntax.Node, target *syntax.Stmt, functions map[string]bool, safe *bool) bool {
	assert.That(node != nil && safe != nil, "node and safety flag required")
	switch n := node.(type) {
	case *syntax.FuncDecl:
		functions[n.Name.Value] = true
		return false
	case *syntax.Assign:
		if n.Name != nil && (n.Name.Value == "PATH" || n.Name.Value == "PWD" || n.Name.Value == "OLDPWD") {
			*safe = false
		}
	case *syntax.ForClause, *syntax.IfClause, *syntax.CaseClause, *syntax.ArithmExp, *syntax.ArithmCmd:
		*safe = false
	case *syntax.Stmt:
		if n == target {
			return false
		}
		if n.Background || !sedPrefixStmtSafe(n, functions) {
			*safe = false
			return false
		}
	}
	assert.That(functions != nil, "function map must stay non-nil")
	return *safe
}

func sedPrefixStmtSafe(stmt *syntax.Stmt, functions map[string]bool) bool {
	assert.That(stmt != nil, "statement must not be nil")
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return true
	}
	name, known := staticCommandName(call.Args[0])
	if !known || functions[name] || !sedPrefixCommandSafe(stmt, call, name) {
		return false
	}
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.ClbOut, syntax.AppOut:
			if _, ok := staticWord(r.Word); !ok || (r.N != nil && r.N.Value != "1") {
				return false
			}
		case syntax.RdrAll, syntax.DplOut:
			return false
		}
	}
	assert.That(name != "", "checked prefix command must have name")
	return true
}

func sedPrefixCommandSafe(stmt *syntax.Stmt, call *syntax.CallExpr, name string) bool {
	assert.That(stmt != nil && call != nil, "statement and call expression required")
	assert.That(name != "", "prefix command name must not be empty")
	base := filepath.Base(name)
	switch base {
	case "cd", "echo":
		return name == base
	case "printf":
		if name != base || len(call.Args) < 2 {
			return false
		}
		format, known := staticWord(call.Args[1])
		return known && !strings.HasPrefix(format, "-v")
	case "cat", "mkdir", "chmod", "sed":
		if !trustedSystemUtility(name, base) {
			return false
		}
		if base != "sed" {
			return true
		}
		if len(call.Args) != 3 || len(stmt.Redirs) == 0 {
			return false
		}
		program, known := staticWord(call.Args[1])
		if !known {
			return false
		}
		_, parsed := parseStaticSed(program)
		assert.That(!parsed || program != "", "parsed sed program must not be empty")
		return parsed
	default:
		return false
	}
}
