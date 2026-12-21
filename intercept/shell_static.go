package intercept

import (
	"os"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

const maxInlineVariants = 64
const maxInlineParses = 256

func collectInlineWordNames(w *syntax.Word, bindings map[string][]string) ([]string, bool) {
	assert.That(w != nil, "word must not be nil")
	var names []string
	seen := map[string]bool{}
	stack := []wordPartFrame{{parts: w.Parts, quoted: false}}
	for len(stack) > 0 {
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, part := range frame.parts {
			switch p := part.(type) {
			case *syntax.Lit:
				if !frame.quoted && strings.ContainsAny(p.Value, "*?[]~") {
					return nil, false
				}
			case *syntax.SglQuoted:
			case *syntax.DblQuoted:
				stack = append(stack, wordPartFrame{parts: p.Parts, quoted: true})
			case *syntax.ParamExp:
				if !frame.quoted || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Names != 0 || p.Exp != nil || len(bindings[p.Param.Value]) == 0 {
					return nil, false
				}
				if !seen[p.Param.Value] {
					names = append(names, p.Param.Value)
					seen[p.Param.Value] = true
				}
			default:
				return nil, false
			}
		}
	}
	assert.That(len(stack) == 0, "inline word part stack must drain")
	return names, true
}

// inlineShellWords resolves inline shell code from finite loop bindings without host variables.
func inlineShellWords(w *syntax.Word, bindings map[string][]string) ([]string, bool) {
	if w == nil {
		return nil, false
	}
	names, ok := collectInlineWordNames(w, bindings)
	if !ok {
		return nil, false
	}
	envs := [][]string{nil}
	for _, name := range names {
		if len(envs) > maxInlineVariants/len(bindings[name]) {
			return nil, false
		}
		var next [][]string
		for _, env := range envs {
			for _, value := range bindings[name] {
				pairs := make([]string, 0, len(env)+1)
				pairs = append(pairs, env...)
				pairs = append(pairs, name+"="+value)
				next = append(next, pairs)
			}
		}
		envs = next
	}
	var words []string
	for _, env := range envs {
		fields, err := expand.Fields(&expand.Config{Env: expand.ListEnviron(env...), NoUnset: true}, w)
		if err != nil || len(fields) != 1 || len(fields[0]) > maxReviewScriptBytes {
			return nil, false
		}
		words = append(words, fields[0])
	}
	assert.That(len(words) == len(envs), "expanded words must match env combinations")
	assert.That(len(words) <= maxInlineVariants, "inline word variants must stay bounded")
	return words, true
}

// loopBindingWrites records variable writes and commands that invalidate static loop values.
func loopBindingWrites(tree *syntax.File, constants map[string]shellConstant) (map[string]bool, bool) {
	assert.That(tree != nil, "syntax tree must not be nil")
	writes := map[string]bool{}
	unknown := false
	loops := map[string]int{}
	var parents []syntax.Node
	syntax.Walk(tree, func(node syntax.Node) bool {
		if node == nil {
			popLoopParent(&parents, loops)
			return true
		}
		parents = append(parents, node)
		if visitLoopBindingNode(node, constants, writes, loops) {
			unknown = true
		}
		return true
	})
	assert.That(len(parents) == 0, "loop binding parent stack must balance")
	return writes, unknown
}

func popLoopParent(parents *[]syntax.Node, loops map[string]int) {
	assert.That(parents != nil && len(*parents) > 0 && loops != nil, "parent stack and loops map required")
	parent := (*parents)[len(*parents)-1]
	*parents = (*parents)[:len(*parents)-1]
	if loop, ok := parent.(*syntax.ForClause); ok {
		if iter, ok := loop.Loop.(*syntax.WordIter); ok {
			loops[iter.Name.Value]--
		}
	}
	assert.That(loops != nil, "loops map stayed non-nil")
}

func visitLoopBindingNode(node syntax.Node, constants map[string]shellConstant, writes map[string]bool, loops map[string]int) bool {
	assert.That(node != nil && writes != nil && loops != nil, "node, writes, and loops required")
	switch n := node.(type) {
	case *syntax.Assign:
		if n.Name != nil {
			writes[n.Name.Value] = true
		}
	case *syntax.ForClause:
		if iter, ok := n.Loop.(*syntax.WordIter); ok {
			if loops[iter.Name.Value] > 0 {
				writes[iter.Name.Value] = true
			}
			loops[iter.Name.Value]++
		}
	case *syntax.FuncDecl, *syntax.ArithmExp, *syntax.ArithmCmd, *syntax.CStyleLoop:
		return true
	case *syntax.ParamExp:
		if n.Exp != nil && (n.Exp.Op == syntax.AssignUnset || n.Exp.Op == syntax.AssignUnsetOrNull) {
			writes[n.Param.Value] = true
		}
	case *syntax.CallExpr:
		return loopBindingCallUnknown(n, constants)
	}
	assert.That(writes != nil, "writes map stayed non-nil")
	return false
}

func loopBindingCallUnknown(call *syntax.CallExpr, constants map[string]shellConstant) bool {
	assert.That(call != nil, "call expression must not be nil")
	if len(call.Args) == 0 {
		return false
	}
	resolved, known := constantCallArgs(call.Args, constants)
	if !known {
		return true
	}
	args, name, ok := unwrapScriptCall(resolved)
	if !ok {
		return true
	}
	switch name {
	case "eval", "source", ".", "read", "readarray", "mapfile", "unset", "declare", "typeset", "local", "export", "let", "getopts", "trap", "alias":
		return true
	case "printf":
		if len(args) > 1 {
			values, isStatic := inlineShellWords(args[1], nil)
			return !isStatic || strings.HasPrefix(values[0], "-v")
		}
	}
	assert.That(name != "", "checked command name must not be empty")
	return false
}

func forLoopBindings(loop *syntax.ForClause, bindings map[string][]string, writes map[string]bool, unknown bool) map[string][]string {
	assert.That(loop != nil, "for clause must not be nil")
	next := make(map[string][]string, len(bindings)+1)
	for name, values := range bindings {
		next[name] = values
	}
	iter, ok := loop.Loop.(*syntax.WordIter)
	if !ok {
		return next
	}
	name := iter.Name.Value
	delete(next, name)
	if unknown || writes[name] || loop.Select || !iter.InPos.IsValid() || len(iter.Items) == 0 || len(iter.Items) > maxInlineVariants {
		return next
	}
	var values []string
	for _, item := range iter.Items {
		value, known := staticWord(item)
		if !known {
			return next
		}
		values = append(values, value)
	}
	next[name] = values
	assert.That(len(next[name]) == len(iter.Items), "loop binding count must match items")
	return next
}

func consumeTimeoutDuration(args []*syntax.Word) (rest []*syntax.Word, ok bool) {
	if len(args) == 0 {
		return args, false
	}
	if _, known := staticWord(args[0]); !known {
		return args, false
	}
	assert.That(len(args) >= 1, "timeout duration arg must exist")
	return args[1:], true
}

// unwrapScriptCall strips known command wrappers and rejects unknown option layouts.
func unwrapScriptCall(args []*syntax.Word) ([]*syntax.Word, string, bool) {
	for len(args) > 0 {
		name, ok := staticCommandName(args[0])
		if !ok {
			return args, "", false
		}
		wrapper := filepath.Base(name)
		if !isScriptWrapper(wrapper) {
			assert.That(name != "", "unwrapped command name must not be empty")
			return args, name, true
		}
		original := args
		if len(args) == 1 && wrapper != "timeout" {
			return args, name, true
		}
		next, keepOriginal, valid := unwrapWrapperOptions(wrapper, args[1:])
		if !valid {
			return next, "", false
		}
		if keepOriginal || (len(next) == 0 && wrapper != "timeout") {
			return original, name, true
		}
		if wrapper == "timeout" {
			next, ok = consumeTimeoutDuration(next)
			if !ok {
				return next, "", false
			}
		}
		args = next
	}
	assert.That(len(args) == 0, "exhausted wrapper unwrap must have empty args")
	return args, "", false
}

func isScriptWrapper(wrapper string) bool {
	assert.That(wrapper != "", "wrapper name must not be empty")
	switch wrapper {
	case "env", "sudo", "exec", "timeout", "nohup", "command", "builtin", "time":
		assert.That(wrapper != "", "matched wrapper must be non-empty")
		return true
	}
	return false
}

func unwrapWrapperOptions(wrapper string, args []*syntax.Word) (rest []*syntax.Word, keepOriginal, valid bool) {
	assert.That(wrapper != "", "wrapper name must not be empty")
	for len(args) > 0 {
		value, known := staticWord(args[0])
		if !known {
			return args, false, false
		}
		if value == "--" {
			return args[1:], false, true
		}
		if wrapper == "env" && strings.Contains(value, "=") && !strings.HasPrefix(value, "-") {
			args = args[1:]
			continue
		}
		if !strings.HasPrefix(value, "-") || value == "-" {
			return args, false, true
		}
		consume, keep, ok := wrapperOptionArity(wrapper, value)
		if !ok {
			return args, false, false
		}
		if keep {
			return args, true, true
		}
		if len(args) < consume {
			return args, false, false
		}
		args = args[consume:]
	}
	assert.That(len(args) == 0, "completed option scan must drain args")
	return args, false, true
}

func wrapperOptionArity(wrapper, value string) (consume int, keepOriginal, ok bool) {
	assert.That(wrapper != "" && value != "", "wrapper and option value required")
	switch wrapper {
	case "timeout":
		return timeoutOptionArity(value)
	case "time":
		return timeOptionArity(value)
	case "sudo":
		return sudoOptionArity(value)
	case "env":
		return envOptionArity(value)
	case "exec":
		if value == "-a" {
			return 2, false, true
		}
		return 1, false, value == "-c" || value == "-l"
	case "command":
		if value == "-v" || value == "-V" {
			return 0, true, true
		}
		return 1, false, value == "-p"
	default:
		return 0, false, false
	}
}

func timeoutOptionArity(value string) (consume int, keepOriginal, ok bool) {
	assert.That(value != "", "timeout option value required")
	switch value {
	case "-s", "--signal", "-k", "--kill-after":
		return 2, false, true
	case "--foreground", "--preserve-status", "--verbose", "-v":
		return 1, false, true
	default:
		ok = strings.HasPrefix(value, "--signal=") || strings.HasPrefix(value, "--kill-after=")
		assert.That(!ok || strings.HasPrefix(value, "--"), "long timeout option must start with --")
		return 1, false, ok
	}
}

func timeOptionArity(value string) (consume int, keepOriginal, ok bool) {
	assert.That(value != "", "time option value required")
	switch value {
	case "-f", "--format", "-o", "--output":
		return 2, false, true
	case "-a", "--append", "-p", "--portability", "-q", "--quiet", "-v", "--verbose":
		return 1, false, true
	case "--help", "--version":
		return 0, true, true
	default:
		ok = strings.HasPrefix(value, "--format=") || strings.HasPrefix(value, "--output=") || strings.HasPrefix(value, "-f") || strings.HasPrefix(value, "-o")
		assert.That(!ok || strings.HasPrefix(value, "-"), "time option must start with -")
		return 1, false, ok
	}
}

func sudoOptionArity(value string) (consume int, keepOriginal, ok bool) {
	assert.That(value != "", "sudo option value required")
	switch value {
	case "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "--close-from", "-T", "--command-timeout":
		return 2, false, true
	case "-n", "--non-interactive", "-E", "--preserve-env", "-H", "--set-home", "-S", "--stdin", "-k", "--reset-timestamp":
		return 1, false, true
	default:
		ok = strings.HasPrefix(value, "--user=") || strings.HasPrefix(value, "--group=") || strings.HasPrefix(value, "--preserve-env=")
		assert.That(!ok || strings.HasPrefix(value, "--"), "long sudo option must start with --")
		return 1, false, ok
	}
}

func envOptionArity(value string) (consume int, keepOriginal, ok bool) {
	assert.That(value != "", "env option value required")
	switch value {
	case "-u", "--unset":
		return 2, false, true
	case "-i", "--ignore-environment", "-0", "--null", "-v", "--debug":
		return 1, false, true
	default:
		ok = strings.HasPrefix(value, "--unset=")
		assert.That(!ok || strings.HasPrefix(value, "--unset="), "long env option must start with --unset=")
		return 1, false, ok
	}
}

type redirWriteSummary struct {
	writes       []scriptReference
	input        *syntax.Redirect
	appendOutput bool
	inputs       int
	outputs      int
}

func summarizeStmtRedirWrites(stmt *syntax.Stmt, dir string) redirWriteSummary {
	assert.That(stmt != nil, "statement must not be nil")
	var s redirWriteSummary
	for _, r := range stmt.Redirs {
		stdin := r.N == nil || r.N.Value == "0"
		stdout := r.N == nil || r.N.Value == "1"
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc, syntax.RdrIn, syntax.DplIn:
			if stdin {
				s.inputs++
				s.input = r
			}
		case syntax.RdrOut, syntax.ClbOut, syntax.AppOut, syntax.RdrAll:
			if !stdout && r.Op != syntax.RdrAll {
				continue
			}
			s.outputs++
			s.appendOutput = s.appendOutput || r.Op == syntax.AppOut
			if path, ok := resolveWriteRedirPath(r.Word, dir); ok {
				s.writes = append(s.writes, scriptReference{
					path:      path,
					generated: true,
					problem:   "the script content written inside the command or its execution path is uncertain",
				})
			}
		}
	}
	assert.That(s.inputs >= 0 && s.outputs >= 0, "redirect counts must be non-negative")
	return s
}

func resolveWriteRedirPath(word *syntax.Word, dir string) (string, bool) {
	path, known := staticWord(word)
	if !known || path == "" {
		return "", false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	if filepath.IsAbs(path) || dir != "" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return "", false
		}
		path = absolute
	}
	assert.That(path != "", "resolved write path must not be empty")
	assert.That(known, "write path must be statically known")
	return path, true
}

// generatedScriptWrites captures literal files written by cat heredocs or static sed.
func generatedScriptWrites(stmt *syntax.Stmt, args []*syntax.Word, dir string, topLevel bool, generated map[string]scriptReference, allowSed bool) []scriptReference {
	assert.That(stmt != nil, "statement must not be nil")
	s := summarizeStmtRedirWrites(stmt, dir)
	if allowSed && len(s.writes) == 1 && s.outputs == 1 && s.inputs == 0 && !s.appendOutput && topLevel && !stmt.Background {
		content, problem, known := generatedSedSnapshot(stmt, args, dir, s.writes[0].path, generated)
		if known {
			s.writes[0].problem = ""
			s.writes[0].inline = true
			s.writes[0].content = content
			return s.writes
		}
		if problem != "" {
			s.writes[0].problem = problem
		}
	}
	if !isCapturableCatHeredoc(stmt, args, s, topLevel) {
		return s.writes
	}
	content, ok := extractHeredocContent(s.input)
	if !ok {
		return s.writes
	}
	content, problem, ok := applyAppendContent(s.writes[0].path, content, s.appendOutput, generated)
	if !ok {
		if problem != "" {
			s.writes[0].problem = problem
		}
		return s.writes
	}
	s.writes[0].problem = ""
	s.writes[0].inline = true
	s.writes[0].content = content
	assert.That(s.writes[0].inline, "captured heredoc write must set inline flag")
	return s.writes
}

func isCapturableCatHeredoc(stmt *syntax.Stmt, args []*syntax.Word, s redirWriteSummary, topLevel bool) bool {
	assert.That(stmt != nil, "statement must not be nil")
	if len(s.writes) != 1 || s.outputs != 1 || s.inputs != 1 || s.input == nil || (s.input.Op != syntax.Hdoc && s.input.Op != syntax.DashHdoc) || !topLevel || stmt.Background || len(args) != 1 {
		return false
	}
	name, known := staticCommandName(args[0])
	if !known || filepath.Base(name) != "cat" {
		return false
	}
	// Accept only stderr-to-stdout copy on cat; reject other descriptor edits.
	for _, r := range stmt.Redirs {
		if r.Op == syntax.RdrAll {
			return false
		}
		if r.Op == syntax.DplOut {
			target, ok := staticWord(r.Word)
			if r.N == nil || r.N.Value != "2" || !ok || target != "1" {
				return false
			}
		}
	}
	assert.That(filepath.Base(name) == "cat", "heredoc command must be cat")
	return true
}

func extractHeredocContent(input *syntax.Redirect) (string, bool) {
	assert.That(input != nil, "heredoc redirect must not be nil")
	quoted := false
	syntax.Walk(input.Word, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			quoted = true
		case *syntax.Lit:
			quoted = quoted || strings.Contains(n.Value, "\\")
		}
		return true
	})
	body := input.Hdoc
	if body == nil {
		body = &syntax.Word{}
	}
	content, ok := renderLiteralHeredoc(body, quoted)
	if !ok {
		return "", false
	}
	if input.Op == syntax.DashHdoc {
		lines := strings.Split(content, "\n")
		for i := range lines {
			lines[i] = strings.TrimLeft(lines[i], "\t")
		}
		content = strings.Join(lines, "\n")
	}
	assert.That(ok, "rendered heredoc must succeed")
	return content, true
}

func renderLiteralHeredoc(body *syntax.Word, quoted bool) (string, bool) {
	assert.That(body != nil, "heredoc body must not be nil")
	if quoted {
		var b strings.Builder
		for _, part := range body.Parts {
			lit, ok := part.(*syntax.Lit)
			if !ok {
				return "", false
			}
			b.WriteString(lit.Value)
		}
		assert.That(quoted, "quoted heredoc path requires quoted flag")
		return b.String(), true
	}
	// Accept literal unquoted heredocs only and expand escape sequences without running code.
	for _, part := range body.Parts {
		if _, ok := part.(*syntax.Lit); !ok {
			return "", false
		}
	}
	content, err := expand.Document(&expand.Config{NoUnset: true}, body)
	if err != nil {
		return "", false
	}
	assert.That(err == nil, "heredoc document expand succeeded")
	return content, true
}

func applyAppendContent(path, content string, appendOutput bool, generated map[string]scriptReference) (out, problem string, ok bool) {
	if !appendOutput {
		assert.That(!appendOutput, "non-append write keeps content unchanged")
		return content, "", true
	}
	previous := generated[path]
	if previous.path != "" {
		if !previous.inline || previous.problem != "" {
			return "", "", false
		}
		assert.That(previous.inline, "previous generated script must be inline")
		return previous.content + content, "", true
	}
	if !filepath.IsAbs(path) {
		return "", "", false
	}
	old, err := readScript(path)
	if err != nil && !os.IsNotExist(err) {
		return "", "cannot read the script content before the append: " + err.Error(), false
	}
	out = string(old) + content
	assert.That(len(out) >= len(content), "appended content cannot shrink")
	return out, "", true
}

// staticScriptPreparation accepts safe setup commands that precede a heredoc write.
func staticScriptPreparation(stmt *syntax.Stmt) bool {
	stack := []*syntax.Stmt{stmt}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil || cur.Background {
			return false
		}
		if binary, ok := cur.Cmd.(*syntax.BinaryCmd); ok {
			if binary.Op != syntax.AndStmt {
				return false
			}
			stack = append(stack, binary.Y, binary.X)
			continue
		}
		if !staticPrepCallValid(cur.Cmd) {
			return false
		}
	}
	assert.That(len(stack) == 0, "script preparation stack must drain")
	assert.That(stmt != nil, "validated preparation statement must not be nil")
	return true
}

func staticPrepAssignsValid(assigns []*syntax.Assign) bool {
	if len(assigns) == 0 {
		return false
	}
	for _, assign := range assigns {
		if assign.Name == nil || assign.Array != nil || assign.Index != nil {
			return false
		}
		if _, known := staticWord(assign.Value); !known {
			return false
		}
	}
	assert.That(len(assigns) > 0, "assignment prep must have assignments")
	assert.That(assigns[0].Name != nil, "first validated assignment must have name")
	return true
}

func staticPrepCallValid(cmd syntax.Command) bool {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	if len(call.Args) == 0 {
		return staticPrepAssignsValid(call.Assigns)
	}
	name, known := staticCommandName(call.Args[0])
	if !known {
		return false
	}
	if name == "cd" && len(call.Args) == 2 {
		path, okPath := staticWord(call.Args[1])
		return okPath && path != "-"
	}
	if name != "mkdir" || len(call.Args) < 3 {
		return false
	}
	flag, okFlag := staticWord(call.Args[1])
	if !okFlag || (flag != "-p" && flag != "--parents") {
		return false
	}
	for _, arg := range call.Args[2:] {
		if _, okArg := staticWord(arg); !okArg {
			return false
		}
	}
	assert.That(name == "mkdir", "validated mkdir prep must be mkdir")
	assert.That(len(call.Args) >= 3, "validated mkdir must include path args")
	return true
}

// literalShellParts strips shell quotes from literal words without host environment lookups.
func literalShellParts(parts []syntax.WordPart) (string, bool) {
	stack := []wordPartFrame{{parts: parts, quoted: false}}
	for len(stack) > 0 {
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, part := range frame.parts {
			switch p := part.(type) {
			case *syntax.Lit:
				if !frame.quoted && unquotedExpansion(p.Value) {
					return "", false
				}
			case *syntax.SglQuoted:
			case *syntax.DblQuoted:
				stack = append(stack, wordPartFrame{parts: p.Parts, quoted: true})
			default:
				return "", false
			}
		}
	}
	fields, err := expand.Fields(&expand.Config{NoUnset: true}, &syntax.Word{Parts: parts})
	if err != nil || len(fields) != 1 {
		return "", false
	}
	assert.That(len(stack) == 0, "literal part stack must drain")
	assert.That(len(fields) == 1, "literal shell word must expand to one field")
	return fields[0], true
}

func unquotedExpansion(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' {
			i++
			continue
		}
		if strings.ContainsRune("*?[]~", rune(value[i])) {
			assert.That(i < len(value), "matched wildcard index must be in bounds")
			return true
		}
	}
	assert.That(!strings.ContainsAny(value, "*?[]~") || strings.Contains(value, "\\"), "unmatched value must lack unescaped wildcards")
	return false
}

func interpreterInfoOnly(name, option string) bool {
	assert.That(name != "", "interpreter name must not be empty")
	if strings.HasPrefix(name, "python") {
		switch option {
		case "-V", "--version", "-h", "--help", "--help-all", "--help-env", "--help-xoptions":
			assert.That(strings.HasPrefix(option, "-"), "python info option must start with -")
			return true
		}
	}
	if name == "node" || name == "nodejs" {
		switch option {
		case "-v", "--version", "-h", "--help":
			assert.That(strings.HasPrefix(option, "-"), "node info option must start with -")
			return true
		}
	}
	return false
}
