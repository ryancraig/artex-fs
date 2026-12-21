package intercept

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

// semscope: allow(NASA-P10-06) immutable compiled regex
var scriptInterpreter = regexp.MustCompile(`^(python[0-9.]*|bash|sh|zsh|fish|node|nodejs|ruby|perl|php|pwsh|powershell)$`)

type scriptReference struct {
	path, problem string
	direct        bool
	inline        bool
	generated     bool
	content       string
}

type scriptWorkItem struct {
	command string
	dir     string
	depth   int
}

type scriptWalker struct {
	command              string
	dir                  string
	depth                int
	tree                 *syntax.File
	topStatements        map[*syntax.Stmt]bool
	constants            map[string]shellConstant
	allowSed             bool
	sedAnalysisRemaining int
	envAnalysisRemaining int
	sourceInputs         map[*syntax.CallExpr]reviewSourceInput
	generated            map[string]scriptReference
	bindings             map[string][]string
	scopes               []map[string][]string
	writes               map[string]bool
	unknownWrites        bool
	refs                 *[]scriptReference
	queue                *[]scriptWorkItem
}

// staticWord resolves a literal shell word without a shell or variable lookup.
func staticWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	val, ok := staticParts(w.Parts)
	assert.That(ok || val == "", "failed static word must return empty string")
	assert.That(w != nil, "word must stay non-nil")
	return val, ok
}

// staticCommandName resolves a literal command name and also accepts the POSIX [ builtin.
func staticCommandName(w *syntax.Word) (string, bool) {
	if value, ok := staticWord(w); ok {
		assert.That(ok, "static word succeeded")
		return value, true
	}
	if w != nil && len(w.Parts) == 1 {
		if lit, ok := w.Parts[0].(*syntax.Lit); ok && (lit.Value == "[" || lit.Value == "[[") {
			assert.That(lit.Value == "[" || lit.Value == "[[", "POSIX test builtin matched")
			return lit.Value, true
		}
	}
	return "", false
}

func staticParts(parts []syntax.WordPart) (string, bool) {
	val, ok := literalShellParts(parts)
	assert.That(ok || val == "", "failed static parts must return empty string")
	return val, ok
}

func scriptReferences(command, dir string, depth int) []scriptReference {
	remaining := maxInlineParses
	queue := []scriptWorkItem{{command: command, dir: dir, depth: depth}}
	var refs []scriptReference
	for len(queue) > 0 {
		item := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		collectScriptRefsForItem(item, &remaining, &refs, &queue)
	}
	assert.That(len(queue) == 0, "script reference worklist must drain")
	assert.That(remaining >= 0, "inline parse budget must not go negative")
	return refs
}

func collectScriptRefsForItem(item scriptWorkItem, remaining *int, refs *[]scriptReference, queue *[]scriptWorkItem) {
	assert.That(remaining != nil && refs != nil && queue != nil, "budget, refs, and queue pointers required")
	if *remaining <= 0 || len(item.command) > maxReviewScriptBytes {
		*refs = append(*refs, scriptReference{problem: "Shell inline execution content exceeds the static analysis total limit"})
		return
	}
	*remaining--
	if item.depth > 4 {
		*refs = append(*refs, scriptReference{problem: "nested Shell command depth exceeds the static analysis range"})
		return
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(item.command), "review")
	if err != nil {
		*refs = append(*refs, scriptReference{problem: "cannot statically parse the current Shell command: " + err.Error()})
		return
	}
	topStatements := collectStraightLineStmts(tree)
	constants := shellConstants(tree, topStatements)
	writes, unknownWrites := loopBindingWrites(tree, constants)
	w := &scriptWalker{
		command:              item.command,
		dir:                  item.dir,
		depth:                item.depth,
		tree:                 tree,
		topStatements:        topStatements,
		constants:            constants,
		allowSed:             staticSedCommandUnshadowed(tree),
		sedAnalysisRemaining: 8192,
		envAnalysisRemaining: 8192,
		sourceInputs:         map[*syntax.CallExpr]reviewSourceInput{},
		generated:            map[string]scriptReference{},
		writes:               writes,
		unknownWrites:        unknownWrites,
		refs:                 refs,
		queue:                queue,
	}
	w.walk()
	assert.That(len(w.scopes) == 0, "AST scope stack must balance")
}

func markPipeProducerStmt(binary *syntax.BinaryCmd, topStatements map[*syntax.Stmt]bool) {
	assert.That(binary != nil && topStatements != nil, "binary command and map required")
	call, isCall := binary.X.Cmd.(*syntax.CallExpr)
	if !isCall || len(call.Args) != 1 {
		return
	}
	if name, known := staticCommandName(call.Args[0]); known && name == "cat" {
		topStatements[binary.X] = true
	}
	assert.That(topStatements != nil, "straight-line statement map stayed non-nil")
}

func collectStraightLineStmts(tree *syntax.File) map[*syntax.Stmt]bool {
	assert.That(tree != nil, "syntax tree must not be nil")
	topStatements := map[*syntax.Stmt]bool{}
	stack := make([]*syntax.Stmt, 0, len(tree.Stmts))
	for i := len(tree.Stmts) - 1; i >= 0; i-- {
		stack = append(stack, tree.Stmts[i])
	}
	for len(stack) > 0 {
		stmt := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if stmt == nil || stmt.Background {
			continue
		}
		binary, ok := stmt.Cmd.(*syntax.BinaryCmd)
		if !ok {
			topStatements[stmt] = true
			continue
		}
		if binary.Op == syntax.Pipe || binary.Op == syntax.PipeAll {
			markPipeProducerStmt(binary, topStatements)
			continue
		}
		if binary.Op != syntax.AndStmt {
			continue
		}
		if staticScriptPreparation(binary.X) {
			stack = append(stack, binary.Y)
		}
		stack = append(stack, binary.X)
	}
	assert.That(len(stack) == 0, "straight-line statement stack must drain")
	return topStatements
}

func (w *scriptWalker) walk() {
	assert.That(w != nil && w.tree != nil, "walker and tree must not be nil")
	syntax.Walk(w.tree, func(node syntax.Node) bool {
		if node == nil {
			w.bindings = w.scopes[len(w.scopes)-1]
			w.scopes = w.scopes[:len(w.scopes)-1]
			return true
		}
		if _, ok := node.(*syntax.FuncDecl); ok {
			return false
		}
		w.scopes = append(w.scopes, w.bindings)
		if loop, ok := node.(*syntax.ForClause); ok {
			w.bindings = forLoopBindings(loop, w.bindings, w.writes, w.unknownWrites)
		}
		if stmt, ok := node.(*syntax.Stmt); ok {
			w.visitStmt(stmt)
		}
		return true
	})
	assert.That(len(w.scopes) == 0, "walker scopes must be empty after walk")
}

func (w *scriptWalker) trackWrites(stmt *syntax.Stmt, args []*syntax.Word) {
	assert.That(w != nil && stmt != nil, "walker and statement required")
	sedKnown := false
	if w.allowSed && len(args) == 3 && len(stmt.Redirs) > 0 {
		if name, known := staticCommandName(args[0]); known && filepath.Base(name) == "sed" {
			sedKnown = staticSedPrefixKnown(w.tree, stmt, &w.sedAnalysisRemaining)
		}
	}
	for _, ref := range generatedScriptWrites(stmt, args, w.dir, w.topStatements[stmt], w.generated, sedKnown) {
		w.generated[ref.path] = ref
	}
	assert.That(w.generated != nil, "generated map must remain non-nil")
}

func (w *scriptWalker) add(word *syntax.Word, direct bool) {
	assert.That(w != nil && w.refs != nil, "walker and refs pointer required")
	path, ok := wordConstantValue(word, w.constants)
	if !ok || path == "" {
		*w.refs = append(*w.refs, scriptReference{problem: "the executed script path contains dynamic expansion; the actual file cannot be determined"})
		return
	}
	if !filepath.IsAbs(path) {
		if w.dir == "" {
			if ref, known := w.generated[filepath.Clean(path)]; known {
				ref.direct = direct
				*w.refs = append(*w.refs, ref)
				return
			}
			*w.refs = append(*w.refs, scriptReference{path: path, problem: "the execution directory is unknown; the relative script path cannot be resolved"})
			return
		}
		path = filepath.Join(w.dir, path)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		*w.refs = append(*w.refs, scriptReference{path: path, problem: "cannot resolve the absolute path"})
		return
	}
	if ref, exists := w.generated[absolute]; exists {
		ref.direct = direct
		*w.refs = append(*w.refs, ref)
		return
	}
	*w.refs = append(*w.refs, scriptReference{path: absolute, direct: direct})
	assert.That(len(*w.refs) > 0, "add must record a script reference")
}

func (w *scriptWalker) visitStmt(stmt *syntax.Stmt) {
	assert.That(w != nil && stmt != nil, "walker and statement required")
	if stmt.Cmd == nil {
		w.trackWrites(stmt, nil)
		return
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return
	}
	if len(call.Args) == 0 {
		w.trackWrites(stmt, call.Args)
		return
	}
	args, resolved := constantCallArgs(call.Args, w.constants)
	_, ok = staticCommandName(args[0])
	if !resolved || !ok {
		*w.refs = append(*w.refs, scriptReference{problem: "dynamic command entry point; cannot determine whether a script is executed"})
		return
	}
	wrappedArgs := args
	var name string
	args, name, ok = unwrapScriptCall(args)
	if !ok {
		*w.refs = append(*w.refs, scriptReference{problem: "the execution entry point of the wrapper command is uncertain"})
		return
	}
	w.trackWrites(stmt, args)
	w.dispatchCommand(stmt, call, name, args, wrappedArgs)
	assert.That(name != "", "dispatched command name must not be empty")
}

func (w *scriptWalker) dispatchCommand(stmt *syntax.Stmt, call *syntax.CallExpr, name string, args, wrappedArgs []*syntax.Word) {
	assert.That(w != nil && stmt != nil && call != nil, "walker, statement, and call required")
	base := filepath.Base(name)
	if base == "cd" {
		w.handleCD(args)
		return
	}
	if base == "source" || base == "." {
		w.handleSource(call, args)
		return
	}
	if scriptInterpreter.MatchString(base) {
		w.handleInterpreter(stmt, call, name, base, args, wrappedArgs)
		return
	}
	if strings.Contains(name, "/") || knownScriptExtension(name) {
		w.add(args[0], true)
	}
	assert.That(base != "", "command base name must not be empty")
}

func (w *scriptWalker) handleCD(args []*syntax.Word) {
	assert.That(w != nil, "walker must not be nil")
	for path := range w.generated {
		if !filepath.IsAbs(path) {
			delete(w.generated, path)
		}
	}
	if len(args) != 2 {
		w.dir = ""
		return
	}
	path, known := staticWord(args[1])
	if !known || path == "-" {
		w.dir = ""
		return
	}
	if filepath.IsAbs(path) {
		w.dir = path
	} else if w.dir != "" {
		w.dir = filepath.Join(w.dir, path)
	}
	assert.That(w.generated != nil, "generated map must remain non-nil")
}

func (w *scriptWalker) handleSource(call *syntax.CallExpr, args []*syntax.Word) {
	assert.That(w != nil && call != nil, "walker and call required")
	if len(args) <= 1 {
		*w.refs = append(*w.refs, scriptReference{problem: "source is missing a script path"})
		return
	}
	before := len(*w.refs)
	w.add(args[1], false)
	if len(*w.refs) <= before {
		return
	}
	index := len(*w.refs) - 1
	ref := (*w.refs)[index]
	// Reuse one snapshot read for environment checks and the review payload.
	if ref.problem == "" && !ref.inline {
		raw, err := readScript(ref.path)
		if err != nil {
			ref.problem = err.Error()
		} else {
			ref.inline = true
			ref.content = string(raw)
		}
	}
	(*w.refs)[index] = ref
	w.sourceInputs[call] = reviewSourceInput{ref: ref}
	assert.That(len(*w.refs) > before, "source call must append a reference")
}

func (w *scriptWalker) handleInterpreter(stmt *syntax.Stmt, call *syntax.CallExpr, name, base string, args, wrappedArgs []*syntax.Word) {
	assert.That(w != nil && stmt != nil && call != nil, "walker, statement, and call required")
	shell := base == "bash" || base == "sh" || base == "zsh" || base == "fish"
	if w.scanInterpreterArgs(call, name, base, shell, args, wrappedArgs) {
		return
	}
	for _, r := range stmt.Redirs {
		if r.Op == syntax.RdrIn {
			w.add(r.Word, false)
			return
		}
		if r.Hdoc != nil || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc || r.Op == syntax.WordHdoc {
			return
		}
	}
	if len(args) > 1 || len(w.tree.Stmts) > 1 || strings.Contains(w.command, "|") {
		*w.refs = append(*w.refs, scriptReference{problem: "the interpreter executes code from external standard input; no file snapshot can be taken"})
	}
	assert.That(base != "", "interpreter base name must not be empty")
}

func (w *scriptWalker) scanInterpreterArgs(call *syntax.CallExpr, name, base string, shell bool, args, wrappedArgs []*syntax.Word) bool {
	assert.That(w != nil && call != nil, "walker and call required")
	for i := 1; i < len(args); i++ {
		value, literal := staticWord(args[i])
		if !literal {
			w.add(args[i], false)
			return true
		}
		if isInlineInterpreterOption(shell, value) {
			w.handleInlineInterpreterArg(shell, args, i)
			return true
		}
		if interpreterInfoOnly(base, value) {
			return true
		}
		if value == "-m" && strings.HasPrefix(base, "python") {
			w.handlePythonModuleArg(call, name, args, wrappedArgs, i)
			return true
		}
		if value == "-" {
			return false
		}
		if value == "--" {
			if i+1 < len(args) {
				w.add(args[i+1], false)
				return true
			}
			return false
		}
		done, advance := w.handleInterpreterFlag(shell, value, args, i)
		if done {
			return true
		}
		i += advance
	}
	assert.That(base != "", "interpreter base name must not be empty")
	return false
}

func isInlineInterpreterOption(shell bool, value string) bool {
	assert.That(value != "", "interpreter option must not be empty")
	if shell {
		ok := value == "--command" || (strings.HasPrefix(value, "-") && !strings.HasPrefix(value, "--") && strings.Contains(value, "c"))
		assert.That(!ok || strings.HasPrefix(value, "-"), "shell inline option must start with -")
		return ok
	}
	ok := value == "-c" || value == "-e" || value == "--eval" || value == "--print"
	assert.That(!ok || strings.HasPrefix(value, "-"), "interpreter inline option must start with -")
	return ok
}

func (w *scriptWalker) handleInlineInterpreterArg(shell bool, args []*syntax.Word, idx int) {
	assert.That(w != nil && idx >= 0, "walker and index required")
	if !shell {
		return
	}
	if idx+1 >= len(args) {
		*w.refs = append(*w.refs, scriptReference{problem: "Shell inline execution is missing the command content"})
		return
	}
	variants, known := inlineShellWords(args[idx+1], inlineBindingsAt(args[idx+1], w.bindings, w.constants))
	if !known {
		*w.refs = append(*w.refs, scriptReference{problem: "Shell inline execution content is uncertain"})
		return
	}
	for vIdx := len(variants) - 1; vIdx >= 0; vIdx-- {
		*w.queue = append(*w.queue, scriptWorkItem{command: variants[vIdx], dir: w.dir, depth: w.depth + 1})
	}
	assert.That(len(*w.queue) >= len(variants), "inline variants must enqueue work items")
}

func (w *scriptWalker) handlePythonModuleArg(call *syntax.CallExpr, name string, args, wrappedArgs []*syntax.Word, idx int) {
	assert.That(w != nil && call != nil, "walker and call required")
	if pythonModuleShellEnvironmentUnknown(w.tree, call, name, w.sourceInputs, w.constants, &w.envAnalysisRemaining) {
		*w.refs = append(*w.refs, scriptReference{problem: "an earlier Shell operation may change the Python module environment; the source entry point cannot be confirmed"})
		return
	}
	if idx+1 >= len(args) {
		*w.refs = append(*w.refs, scriptReference{problem: "Python module execution is missing the module name"})
		return
	}
	module, known := wordConstantValue(args[idx+1], w.constants)
	if !known {
		*w.refs = append(*w.refs, scriptReference{problem: "the Python module name contains dynamic expansion"})
		return
	}
	wrapperPrefix := wrappedArgs[:len(wrappedArgs)-len(args)]
	*w.refs = append(*w.refs, pythonModuleReferences(name, module, w.dir, args, wrapperPrefix, call, w.generated, w.constants)...)
	assert.That(module != "", "resolved python module name must not be empty")
}

func (w *scriptWalker) handleInterpreterFlag(shell bool, value string, args []*syntax.Word, idx int) (done bool, advance int) {
	assert.That(w != nil && idx >= 0, "walker and arg index required")
	if shell && (value == "--rcfile" || value == "--init-file") {
		if idx+1 < len(args) {
			w.add(args[idx+1], false)
			return false, 1
		}
		*w.refs = append(*w.refs, scriptReference{problem: "the Shell init option is missing a script path"})
		return true, 0
	}
	if strings.HasPrefix(value, "-") {
		if value == "-W" || value == "-X" || value == "--require" || value == "-r" || (shell && (value == "-o" || value == "-O")) {
			return false, 1
		}
		return false, 0
	}
	w.add(args[idx], false)
	assert.That(len(*w.refs) > 0, "non-flag interpreter argument must record a reference")
	return true, 0
}

func knownScriptExtension(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	assert.That(ext == "" || strings.HasPrefix(ext, "."), "file extension must start with dot")
	switch ext {
	case ".sh", ".bash", ".zsh", ".fish", ".py", ".py3", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".pl", ".php", ".ps1", ".lua":
		assert.That(ext != "", "matched script extension must be non-empty")
		return true
	}
	return false
}

func extractToolCommand(tool string, arguments json.RawMessage) (string, bool) {
	switch tool {
	case "Bash", "shell_open", "shell_send", "command", "script":
	default:
		return "", false
	}
	var fields map[string]any
	if json.Unmarshal(arguments, &fields) != nil {
		return "", false
	}
	key := "command"
	if tool == "shell_send" {
		key = "text"
	}
	command, ok := fields[key].(string)
	if !ok || strings.TrimSpace(command) == "" {
		for _, candidate := range []string{"script", "code", "cmd"} {
			if value, found := fields[candidate].(string); found {
				command = value
				break
			}
		}
	}
	if strings.TrimSpace(command) == "" {
		return "", false
	}
	assert.That(strings.TrimSpace(command) != "", "extracted command must be non-empty")
	assert.That(tool != "", "tool name must not be empty")
	return command, true
}

func scriptRefDedupKey(ref scriptReference) string {
	key := ref.path + ref.problem
	if ref.inline {
		hash := sha256.Sum256([]byte(ref.content))
		key += fmt.Sprintf("%x", hash)
	}
	assert.That(len(key) >= len(ref.path), "dedup key must include path")
	assert.That(!ref.inline || len(key) >= 64, "inline dedup key must include hash")
	return key
}

func materializeScriptSnapshot(tool string, ref scriptReference, total *int) (file ReviewScript, include, complete bool) {
	assert.That(total != nil, "total byte counter pointer required")
	file = ReviewScript{Path: ref.path, ReadError: ref.problem}
	if ref.generated {
		file.Source = "command"
	} else if ref.path != "" {
		file.Source = "file"
	}
	if file.Path == "" {
		file.Path = "<undetermined script>"
	}
	if ref.problem != "" {
		file.Truncated = strings.Contains(ref.problem, "exceeds")
		return file, true, false
	}
	content := []byte(ref.content)
	var err error
	if !ref.inline {
		content, err = readScript(ref.path)
	}
	if err != nil {
		file.ReadError = err.Error()
		file.Truncated = strings.Contains(file.ReadError, "exceeds")
		return file, true, false
	}
	return verifyScriptSnapshotContent(tool, ref, file, content, total)
}

func verifyScriptSnapshotContent(tool string, ref scriptReference, file ReviewScript, content []byte, total *int) (ReviewScript, bool, bool) {
	assert.That(total != nil && file.Path != "", "total counter and file path required")
	file.Bytes = int64(len(content))
	// Skip native binaries invoked directly; interpreters still require readable text.
	if ref.direct && (bytes.HasPrefix(content, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(content, []byte{'M', 'Z'})) {
		return ReviewScript{}, false, true
	}
	if tool == "shell_send" {
		file.ReadError = "the interactive session may have changed directory or connected to a remote host; the local file cannot be confirmed to be the script actually executed"
		return file, true, false
	}
	if !utf8.Valid(content) || bytes.ContainsRune(content, 0) {
		file.ReadError = "the script is not valid UTF-8 text"
		return file, true, false
	}
	if len(content) > maxReviewScriptBytes || *total+len(content) > maxReviewScriptBytes {
		file.ReadError = "the script exceeds the total complete-snapshot limit (1 MiB); part of the content was not attached"
		file.Truncated = true
		return file, true, false
	}
	hash := sha256.Sum256(content)
	file.SHA256 = fmt.Sprintf("%x", hash)
	file.Content = string(content)
	file.Complete = true
	*total += len(content)
	assert.That(*total <= maxReviewScriptBytes, "total script bytes must stay within limit")
	return file, true, true
}

func captureScripts(workingDir, tool string, arguments json.RawMessage) (files []ReviewScript, status string) {
	command, ok := extractToolCommand(tool, arguments)
	if !ok {
		return nil, "not_applicable"
	}
	refs := scriptReferences(command, workingDir, 0)
	seen := map[string]bool{}
	status = "complete"
	total := 0
	for _, ref := range refs {
		key := scriptRefDedupKey(ref)
		if seen[key] {
			continue
		}
		seen[key] = true
		if ref.problem == "" && len(files) >= 8 {
			path := ref.path
			if path == "" {
				path = "<undetermined script>"
			}
			files = append(files, ReviewScript{Path: path, ReadError: "this call exceeds 8 script files"})
			status = "incomplete"
			break
		}
		file, include, complete := materializeScriptSnapshot(tool, ref, &total)
		if !complete {
			status = "incomplete"
		}
		if include {
			files = append(files, file)
		}
	}
	if len(files) == 0 {
		return nil, "not_applicable"
	}
	assert.That(status == "complete" || status == "incomplete", "capture status must be complete or incomplete")
	assert.That(len(files) > 0, "non-empty script result must contain files")
	return files, status
}

func readScript(path string) (raw []byte, err error) {
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() > maxReviewScriptBytes {
		return nil, fmt.Errorf("the script exceeds the complete-snapshot limit (1 MiB)")
	}
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	f, err := root.Open(filepath.Base(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	raw, err = io.ReadAll(io.LimitReader(f, maxReviewScriptBytes+1))
	assert.That(err != nil || len(raw) <= maxReviewScriptBytes+1, "read script must respect read limit")
	assert.That(clean != "", "script path must not be empty")
	return raw, err
}
