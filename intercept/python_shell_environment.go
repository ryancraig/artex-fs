package intercept

import (
	"path/filepath"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

type reviewSourceInput struct{ ref scriptReference }

type envInspectItem struct {
	root   syntax.Node
	prefix bool
	inside bool
	depth  int
	fn     *syntax.FuncDecl
	leave  bool
}

type pythonEnvInspector struct {
	call        *syntax.CallExpr
	name        string
	sources     map[*syntax.CallExpr]reviewSourceInput
	constants   map[string]shellConstant
	remaining   *int
	own         map[*syntax.Assign]bool
	functions   map[string][]*syntax.FuncDecl
	active      map[*syntax.FuncDecl]bool
	sourceBytes int
	unknown     bool
	worklist    []envInspectItem
}

func cutAssignmentKey(value string) string {
	idx := strings.IndexByte(value, '=')
	if idx < 0 {
		return value
	}
	out := value[:idx]
	assert.That(len(out) <= len(value), "assignment key cannot exceed value length")
	assert.That(idx >= 0, "separator index must be non-negative")
	return out
}

func pythonEnvironmentName(name string) bool {
	switch name {
	case "PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "HOME", "PYTHONSAFEPATH":
		assert.That(name != "", "matched python env name must be non-empty")
		return true
	}
	return false
}

// pythonModuleShellEnvironmentUnknown inspects earlier shell nodes without a subprocess.
func pythonModuleShellEnvironmentUnknown(tree *syntax.File, call *syntax.CallExpr, name string, sources map[*syntax.CallExpr]reviewSourceInput, constants map[string]shellConstant, remaining *int) bool {
	assert.That(tree != nil && call != nil && remaining != nil, "tree, call, and budget required")
	if *remaining <= 0 {
		return true
	}
	own := map[*syntax.Assign]bool{}
	for _, a := range call.Assigns {
		own[a] = true
	}
	insp := &pythonEnvInspector{
		call:      call,
		name:      name,
		sources:   sources,
		constants: constants,
		remaining: remaining,
		own:       own,
		functions: map[string][]*syntax.FuncDecl{},
		active:    map[*syntax.FuncDecl]bool{},
		worklist:  []envInspectItem{{root: tree, prefix: true, inside: false, depth: 0}},
	}
	insp.run()
	if !strings.Contains(name, string(filepath.Separator)) && len(insp.functions[name]) > 0 {
		insp.unknown = true
	}
	assert.That(len(insp.worklist) == 0 || insp.unknown, "inspector worklist must drain unless unknown")
	return insp.unknown
}

func (insp *pythonEnvInspector) run() {
	assert.That(insp != nil, "inspector must not be nil")
	for len(insp.worklist) > 0 && !insp.unknown {
		item := insp.worklist[len(insp.worklist)-1]
		insp.worklist = insp.worklist[:len(insp.worklist)-1]
		if item.leave {
			delete(insp.active, item.fn)
			continue
		}
		if item.depth > 4 {
			insp.unknown = true
			return
		}
		if item.fn != nil {
			if insp.active[item.fn] {
				insp.unknown = true
				return
			}
			insp.active[item.fn] = true
			insp.worklist = append(insp.worklist, envInspectItem{fn: item.fn, leave: true})
		}
		insp.walkItem(item)
	}
	assert.That(insp.unknown || len(insp.active) == 0, "active function set must clear on normal exit")
}

func (insp *pythonEnvInspector) walkItem(item envInspectItem) {
	assert.That(insp != nil && item.root != nil, "inspector and syntax root required")
	syntax.Walk(item.root, func(node syntax.Node) bool {
		if node == nil {
			return true
		}
		if insp.unknown {
			return false
		}
		*insp.remaining--
		if *insp.remaining < 0 {
			insp.unknown = true
			return false
		}
		if item.prefix && node.Pos().After(insp.call.Pos()) {
			return false
		}
		return insp.visitNode(node, item.inside, item.depth)
	})
	assert.That(insp.remaining != nil, "budget pointer must remain non-nil")
}

func (insp *pythonEnvInspector) visitNode(node syntax.Node, inside bool, depth int) bool {
	assert.That(insp != nil && node != nil, "inspector and node required")
	switch n := node.(type) {
	case *syntax.FuncDecl:
		insp.functions[n.Name.Value] = append(insp.functions[n.Name.Value], n)
		return false
	case *syntax.ForClause:
		if iter, ok := n.Loop.(*syntax.WordIter); ok && pythonEnvironmentName(iter.Name.Value) {
			insp.unknown = true
		}
	case *syntax.Assign:
		if !insp.own[n] && n.Name != nil && pythonEnvironmentName(n.Name.Value) {
			insp.unknown = true
		}
	case *syntax.DeclClause:
		insp.visitDeclClause(n)
	case *syntax.ParamExp:
		if n.Exp != nil && (n.Exp.Op == syntax.AssignUnset || n.Exp.Op == syntax.AssignUnsetOrNull) && pythonEnvironmentName(n.Param.Value) {
			insp.unknown = true
		}
	case *syntax.ArithmCmd, *syntax.ArithmExp, *syntax.CStyleLoop:
		insp.unknown = true
	case *syntax.CallExpr:
		if n == insp.call {
			return false
		}
		insp.visitCallExpr(n, inside, depth)
	}
	assert.That(insp.functions != nil, "function map must stay non-nil")
	return !insp.unknown
}

func (insp *pythonEnvInspector) visitDeclClause(decl *syntax.DeclClause) {
	assert.That(insp != nil && decl != nil, "inspector and decl clause required")
	if decl.Variant.Value == "nameref" {
		insp.unknown = true
		return
	}
	for _, arg := range decl.Args {
		if arg.Name != nil {
			if pythonEnvironmentName(arg.Name.Value) {
				insp.unknown = true
			}
			continue
		}
		value, known := staticWord(arg.Value)
		variable := cutAssignmentKey(value)
		if !known || pythonEnvironmentName(variable) || (strings.HasPrefix(value, "-") && strings.Contains(strings.TrimPrefix(value, "-"), "n")) {
			insp.unknown = true
			return
		}
	}
	assert.That(decl.Variant != nil, "decl variant must not be nil")
}

func (insp *pythonEnvInspector) visitCallExpr(call *syntax.CallExpr, inside bool, depth int) {
	assert.That(insp != nil && call != nil, "inspector and call expression required")
	args, known := constantCallArgs(call.Args, insp.constants)
	if !known {
		insp.unknown = true
		return
	}
	if len(args) == 0 {
		return
	}
	args, command, known := unwrapScriptCall(args)
	if !known {
		insp.unknown = true
		return
	}
	if defs := insp.functions[command]; len(defs) > 0 {
		insp.enqueueFunctionDefs(command, defs, depth)
		return
	}
	if insp.insideScriptCallUnknown(command, args, inside) {
		insp.unknown = true
		return
	}
	insp.visitBuiltinCommand(call, command, args, inside, depth)
	assert.That(command != "", "resolved command name must not be empty")
}

func (insp *pythonEnvInspector) enqueueFunctionDefs(command string, defs []*syntax.FuncDecl, depth int) {
	assert.That(insp != nil && len(defs) > 0, "inspector and non-empty defs required")
	if command == "cd" || command == "pushd" || command == "popd" {
		insp.unknown = true
		return
	}
	for idx := len(defs) - 1; idx >= 0; idx-- {
		fn := defs[idx]
		insp.worklist = append(insp.worklist, envInspectItem{
			root:   fn.Body,
			prefix: false,
			inside: true,
			depth:  depth + 1,
			fn:     fn,
		})
	}
	assert.That(len(insp.worklist) > 0, "enqueued function defs must push worklist items")
}

func (insp *pythonEnvInspector) insideScriptCallUnknown(command string, args []*syntax.Word, inside bool) bool {
	assert.That(insp != nil, "inspector must not be nil")
	if !inside {
		return false
	}
	if (strings.Contains(command, "/") || knownScriptExtension(command)) && !nativeInterpreterFile(command) {
		return true
	}
	if !scriptInterpreter.MatchString(filepath.Base(command)) {
		return false
	}
	literalInline := false
	if len(args) > 1 {
		option, known := staticWord(args[1])
		if known && interpreterInfoOnly(filepath.Base(command), option) {
			literalInline = true
		}
		if known && (option == "-c" || option == "-e") && len(args) > 2 && strings.HasPrefix(filepath.Base(command), "python") {
			_, literalInline = staticWord(args[2])
		}
	}
	assert.That(command != "", "checked inside command must not be empty")
	return !literalInline
}

func (insp *pythonEnvInspector) visitBuiltinCommand(call *syntax.CallExpr, command string, args []*syntax.Word, inside bool, depth int) {
	assert.That(insp != nil && call != nil, "inspector and call expression required")
	switch command {
	case "eval", "trap", "alias", "let", "getopts", "enable", "pushd", "popd":
		insp.unknown = true
	case "cd":
		if inside {
			insp.unknown = true
		}
	case "source", ".":
		insp.enqueueSourcedFile(call, depth)
	case "read", "readarray", "mapfile", "unset", "export", "readonly", "local", "declare", "typeset":
		insp.checkEnvMutationArgs(command, args[1:])
	case "printf":
		insp.checkPrintfArgs(args)
	}
	assert.That(command != "", "builtin command name must not be empty")
}

func (insp *pythonEnvInspector) enqueueSourcedFile(call *syntax.CallExpr, depth int) {
	assert.That(insp != nil && call != nil, "inspector and call expression required")
	input, known := insp.sources[call]
	if !known || input.ref.problem != "" {
		insp.unknown = true
		return
	}
	content := []byte(input.ref.content)
	if !input.ref.inline {
		var err error
		content, err = readScript(input.ref.path)
		if err != nil {
			insp.unknown = true
			return
		}
	}
	insp.sourceBytes += len(content)
	if insp.sourceBytes > maxReviewScriptBytes || !utf8.Valid(content) || strings.ContainsRune(string(content), 0) {
		insp.unknown = true
		return
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(string(content)), "source")
	if err != nil {
		insp.unknown = true
		return
	}
	insp.worklist = append(insp.worklist, envInspectItem{root: file, prefix: false, inside: true, depth: depth + 1})
	assert.That(insp.sourceBytes <= maxReviewScriptBytes, "sourced bytes must stay within limit")
}

func (insp *pythonEnvInspector) checkEnvMutationArgs(command string, args []*syntax.Word) {
	assert.That(insp != nil && command != "", "inspector and command name required")
	for _, arg := range args {
		value, known := staticWord(arg)
		if !known {
			insp.unknown = true
			return
		}
		variable := cutAssignmentKey(value)
		if pythonEnvironmentName(variable) || (command == "unset" && variable == insp.name) {
			insp.unknown = true
			return
		}
		if strings.HasPrefix(value, "-") && (command == "declare" || command == "typeset" || command == "local") && strings.Contains(strings.TrimPrefix(value, "-"), "n") {
			insp.unknown = true
			return
		}
	}
	assert.That(!insp.unknown, "clean env mutation scan must leave unknown false")
}

func (insp *pythonEnvInspector) checkPrintfArgs(args []*syntax.Word) {
	assert.That(insp != nil, "inspector must not be nil")
	if len(args) <= 1 {
		return
	}
	value, known := staticWord(args[1])
	if !known {
		insp.unknown = true
		return
	}
	if !strings.HasPrefix(value, "-v") {
		return
	}
	var variable string
	if value == "-v" {
		if len(args) < 3 {
			insp.unknown = true
			return
		}
		variable, known = staticWord(args[2])
	} else {
		variable = strings.TrimPrefix(value, "-v")
	}
	if !known || pythonEnvironmentName(variable) {
		insp.unknown = true
	}
	assert.That(strings.HasPrefix(value, "-v"), "checked printf option must start with -v")
}
