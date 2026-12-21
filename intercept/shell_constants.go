package intercept

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

type shellConstant struct {
	value string
	end   syntax.Pos
}

type wordPartFrame struct {
	parts  []syntax.WordPart
	quoted bool
}

// shellConstants collects single literal assignments in straight-line shell scope.
func shellConstants(tree *syntax.File, straight map[*syntax.Stmt]bool) map[string]shellConstant {
	assert.That(tree != nil, "syntax tree must not be nil")
	constants, writes := collectShellConstantCandidates(tree, straight)
	for name := range constants {
		if writes[name] != 1 {
			delete(constants, name)
		}
	}
	if hasUnsafeShellConstantSideEffect(tree, constants) {
		return map[string]shellConstant{}
	}
	assert.That(constants != nil, "constants map must not be nil")
	return constants
}

func collectShellConstantCandidates(tree *syntax.File, straight map[*syntax.Stmt]bool) (constants map[string]shellConstant, writes map[string]int) {
	assert.That(tree != nil, "syntax tree must not be nil")
	constants = map[string]shellConstant{}
	writes = map[string]int{}
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil {
				writes[n.Name.Value]++
			}
		case *syntax.ForClause:
			if iter, ok := n.Loop.(*syntax.WordIter); ok {
				writes[iter.Name.Value]++
			}
		case *syntax.ParamExp:
			if n.Exp != nil && (n.Exp.Op == syntax.AssignUnset || n.Exp.Op == syntax.AssignUnsetOrNull) {
				writes[n.Param.Value]++
			}
		case *syntax.Stmt:
			recordStraightLineAssigns(n, straight, constants)
		}
		return true
	})
	assert.That(constants != nil && writes != nil, "constant and write maps must not be nil")
	return constants, writes
}

func recordStraightLineAssigns(stmt *syntax.Stmt, straight map[*syntax.Stmt]bool, constants map[string]shellConstant) {
	assert.That(stmt != nil && constants != nil, "statement and constants map required")
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || !straight[stmt] || len(call.Args) != 0 {
		return
	}
	for _, assign := range call.Assigns {
		if assign.Name == nil || assign.Append || assign.Index != nil || assign.Array != nil {
			continue
		}
		value, known := staticWord(assign.Value)
		if assign.Value == nil {
			value, known = "", true
		}
		if known {
			constants[assign.Name.Value] = shellConstant{value: value, end: assign.End()}
		}
	}
	assert.That(straight[stmt], "recorded statement must be straight-line")
}

func hasUnsafeShellConstantSideEffect(tree *syntax.File, constants map[string]shellConstant) bool {
	assert.That(tree != nil && constants != nil, "tree and constants map required")
	unknown := false
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl, *syntax.ArithmExp, *syntax.ArithmCmd, *syntax.CStyleLoop:
			unknown = true
		case *syntax.CallExpr:
			if callMutatesConstants(n, constants) {
				unknown = true
			}
		}
		return !unknown
	})
	assert.That(constants != nil, "constants map must stay non-nil")
	return unknown
}

func callMutatesConstants(call *syntax.CallExpr, constants map[string]shellConstant) bool {
	assert.That(call != nil, "call expression must not be nil")
	if len(call.Args) == 0 {
		return false
	}
	args, known := constantCallArgs(call.Args, constants)
	if !known {
		return true
	}
	args, name, known := unwrapScriptCall(args)
	if !known {
		return true
	}
	switch name {
	case "eval", "source", ".", "read", "readarray", "mapfile", "unset", "declare", "typeset", "local", "export", "let", "getopts", "trap", "alias":
		return true
	case "printf":
		if len(args) > 1 {
			value, ok := staticWord(args[1])
			return !ok || strings.HasPrefix(value, "-v")
		}
	}
	assert.That(name != "", "resolved command name must not be empty")
	return false
}

func collectConstantWordPairs(word *syntax.Word, constants map[string]shellConstant) (pairs []string, seen map[string]bool, ok bool) {
	assert.That(word != nil, "word must not be nil")
	pairs = []string{}
	seen = map[string]bool{}
	stack := []wordPartFrame{{parts: word.Parts, quoted: false}}
	for len(stack) > 0 {
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, part := range frame.parts {
			switch p := part.(type) {
			case *syntax.Lit:
				if !frame.quoted && unquotedExpansion(p.Value) {
					return nil, nil, false
				}
			case *syntax.SglQuoted:
			case *syntax.DblQuoted:
				stack = append(stack, wordPartFrame{parts: p.Parts, quoted: true})
			case *syntax.ParamExp:
				if !appendConstantParamPair(p, word.Pos(), frame.quoted, constants, seen, &pairs) {
					return nil, nil, false
				}
			default:
				return nil, nil, false
			}
		}
	}
	assert.That(len(stack) == 0, "word part stack must drain")
	return pairs, seen, true
}

func appendConstantParamPair(p *syntax.ParamExp, wordPos syntax.Pos, quoted bool, constants map[string]shellConstant, seen map[string]bool, pairs *[]string) bool {
	assert.That(p != nil && pairs != nil, "parameter expression and pairs target required")
	value, ok := constants[p.Param.Value]
	if !ok || value.end.After(wordPos) || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Names != 0 || p.Exp != nil {
		return false
	}
	if !quoted && strings.ContainsAny(value.value, "*?[]") {
		return false
	}
	if !seen[p.Param.Value] {
		*pairs = append(*pairs, p.Param.Value+"="+value.value)
		seen[p.Param.Value] = true
	}
	assert.That(seen[p.Param.Value], "constant parameter must be marked seen")
	return true
}

func constantWordFields(word *syntax.Word, constants map[string]shellConstant) ([]string, bool) {
	if word == nil {
		return nil, false
	}
	pairs, seen, ok := collectConstantWordPairs(word, constants)
	if !ok {
		return nil, false
	}
	if value, hasIFS := constants["IFS"]; hasIFS && !value.end.After(word.Pos()) && !seen["IFS"] {
		pairs = append(pairs, "IFS="+value.value)
	}
	fields, err := expand.Fields(&expand.Config{Env: expand.ListEnviron(pairs...), NoUnset: true}, word)
	assert.That(err != nil || fields != nil || len(fields) == 0, "expand.Fields completed")
	assert.That(word != nil, "word must stay non-nil")
	return fields, err == nil
}

func exactShellWord(value string, pos syntax.Pos) *syntax.Word {
	// Keep expanded text as one literal word so later steps do not reparse it.
	w := &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Left: pos, Value: value}}}
	assert.That(len(w.Parts) == 1, "exact shell word must hold one part")
	assert.That(w != nil, "exact shell word must not be nil")
	return w
}

func constantCallArgs(args []*syntax.Word, constants map[string]shellConstant) ([]*syntax.Word, bool) {
	if len(args) == 0 {
		return args, true
	}
	if _, known := staticCommandName(args[0]); known {
		return args, true
	}
	fields, known := constantWordFields(args[0], constants)
	if !known {
		return args, false
	}
	expanded := make([]*syntax.Word, 0, len(fields)+len(args)-1)
	for _, field := range fields {
		expanded = append(expanded, exactShellWord(field, args[0].Pos()))
	}
	expanded = append(expanded, args[1:]...)
	assert.That(len(expanded) >= len(args)-1, "expanded args must keep trailing arguments")
	assert.That(len(args) > 0, "input args must be non-empty")
	return expanded, len(expanded) > 0
}

func inlineBindingsAt(word *syntax.Word, loops map[string][]string, constants map[string]shellConstant) map[string][]string {
	assert.That(word != nil, "word must not be nil")
	bindings := make(map[string][]string, len(loops)+len(constants))
	for name, value := range constants {
		if !value.end.After(word.Pos()) {
			bindings[name] = []string{value.value}
		}
	}
	for name, values := range loops {
		bindings[name] = values
	}
	assert.That(bindings != nil, "bindings map must not be nil")
	return bindings
}
