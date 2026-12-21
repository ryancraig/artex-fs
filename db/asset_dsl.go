package db

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/infrashift/lantern/internal/assert"
)

// Expr is one leaf DSL clause.
type Expr struct {
	Field string
	Op    string
	Value string
}

type astNode struct {
	kind     string
	children []*astNode
	expr     *Expr
}

func leafNode(e Expr) *astNode {
	n := &astNode{kind: "leaf", expr: &e}
	assert.That(n.kind == "leaf", "leaf node kind mismatch")
	return n
}

func knownStringColumn(f string) (string, bool) {
	switch f {
	case "domain", "root_domain", "ip", "url", "page_title", "icp",
		"service_name", "app_name", "bundle_id", "category",
		"app_icp", "method", "service_type", "record_type":
		return f, true
	case "title":
		return "page_title", true
	default:
		return "", false
	}
}

func knownArrayColumn(f string) (string, bool) {
	switch f {
	case "technology", "technologies", "tech":
		return "technologies", true
	default:
		return "", false
	}
}

func knownNumericColumn(f string) (string, bool) {
	switch f {
	case "id", "port", "status_code":
		return f, true
	case "status":
		return "status_code", true
	default:
		return "", false
	}
}

func isKnownField(f string) bool {
	f = strings.ToLower(f)
	_, s := knownStringColumn(f)
	_, a := knownArrayColumn(f)
	_, n := knownNumericColumn(f)
	return s || a || n || f == "company_id" || f == "task_id" || f == "has_auth"
}

const (
	tkField = "FIELD"
	tkBare  = "BARE"
	tkAnd   = "AND"
	tkOr    = "OR"
	tkLP    = "LPAREN"
	tkRP    = "RPAREN"
	tkEOF   = "EOF"
)

type tok struct {
	kind string
	expr *Expr
}

func tokenize(s string) ([]tok, error) {
	var tokens []tok
	i := 0
	for i < len(s) {
		for i < len(s) && unicode.IsSpace(rune(s[i])) {
			i++
		}
		if i >= len(s) {
			break
		}
		nextTok, nextIdx, ok := readNextDSLToken(s, i)
		if ok {
			tokens = append(tokens, nextTok)
		}
		i = nextIdx
	}
	tokens = append(tokens, tok{kind: tkEOF})
	assert.That(len(tokens) > 0, "length invariant failed: len(tokens) > 0")
	assert.That(tokens[len(tokens)-1].kind == tkEOF, "length invariant failed: tokens[len(tokens)-1].kind == tkEOF")
	return tokens, nil
}

func readNextDSLToken(s string, i int) (tok, int, bool) {
	assert.That(i >= 0, "precondition failed: i >= 0")
	assert.That(i < len(s), "length invariant failed: i < len(s)")
	switch s[i] {
	case '(':
		return tok{kind: tkLP}, i + 1, true
	case ')':
		return tok{kind: tkRP}, i + 1, true
	}
	if expr, end, ok := tryParseFieldExpr(s, i); ok {
		return tok{kind: tkField, expr: &expr}, end, true
	}
	word, end := readToken(s, i)
	if word == "" {
		return tok{}, i + 1, false
	}
	switch strings.ToUpper(word) {
	case "AND":
		return tok{kind: tkAnd}, end, true
	case "OR":
		return tok{kind: tkOr}, end, true
	default:
		e := Expr{Field: "", Op: "=", Value: word}
		return tok{kind: tkBare, expr: &e}, end, true
	}
}

const (
	maxDSLLength = 4096
	maxDSLDepth  = 32
	maxDSLNodes  = 4096
)

func dslOpPrec(kind string) int {
	switch kind {
	case tkAnd:
		return 2
	case tkOr:
		return 1
	default:
		return 0
	}
}

func combineDSLOp(vals *[]*astNode, op string) error {
	assert.That(vals != nil, "value stack pointer must not be nil")
	if len(*vals) < 2 {
		return fmt.Errorf("DSL syntax error: incomplete expression")
	}
	right := (*vals)[len(*vals)-1]
	left := (*vals)[len(*vals)-2]
	*vals = (*vals)[:len(*vals)-2]
	nodeKind := "or"
	if op == tkAnd {
		nodeKind = "and"
	}
	if left.kind == nodeKind {
		left.children = append(left.children, right)
		*vals = append(*vals, left)
		return nil
	}
	*vals = append(*vals, &astNode{kind: nodeKind, children: []*astNode{left, right}})
	return nil
}

type dslParseState struct {
	vals       []*astNode
	ops        []string
	depth      int
	expectExpr bool
}

func (st *dslParseState) step(t tok) error {
	assert.That(st != nil, "parser state must not be nil")
	if st.expectExpr {
		return st.stepOperand(t)
	}
	return st.stepOperator(t)
}

func (st *dslParseState) stepOperand(t tok) error {
	assert.That(st != nil, "parser state must not be nil")
	switch t.kind {
	case tkField, tkBare:
		st.vals = append(st.vals, leafNode(*t.expr))
		st.expectExpr = false
		return nil
	case tkLP:
		st.depth++
		if st.depth > maxDSLDepth {
			return fmt.Errorf("DSL syntax error: nesting depth exceeds limit (%d)", maxDSLDepth)
		}
		st.ops = append(st.ops, tkLP)
		return nil
	case tkEOF:
		return fmt.Errorf("DSL syntax error: incomplete expression")
	default:
		return fmt.Errorf("DSL syntax error: unexpected token '%s'", t.kind)
	}
}

func (st *dslParseState) stepOperator(t tok) error {
	assert.That(st != nil, "parser state must not be nil")
	switch t.kind {
	case tkAnd, tkOr:
		prec := dslOpPrec(t.kind)
		for len(st.ops) > 0 && dslOpPrec(st.ops[len(st.ops)-1]) >= prec {
			op := st.ops[len(st.ops)-1]
			st.ops = st.ops[:len(st.ops)-1]
			if err := combineDSLOp(&st.vals, op); err != nil {
				return err
			}
		}
		st.ops = append(st.ops, t.kind)
		st.expectExpr = true
		return nil
	case tkRP:
		return st.closeParen()
	case tkEOF:
		return st.finish()
	default:
		return fmt.Errorf("DSL syntax error: unexpected content '%s'", t.kind)
	}
}

func (st *dslParseState) closeParen() error {
	assert.That(st != nil, "parser state must not be nil")
	for len(st.ops) > 0 && st.ops[len(st.ops)-1] != tkLP {
		op := st.ops[len(st.ops)-1]
		st.ops = st.ops[:len(st.ops)-1]
		if err := combineDSLOp(&st.vals, op); err != nil {
			return err
		}
	}
	if len(st.ops) == 0 {
		return fmt.Errorf("DSL syntax error: unexpected content '%s'", tkRP)
	}
	st.ops = st.ops[:len(st.ops)-1]
	st.depth--
	assert.That(st.depth >= 0, "parenthesis depth must stay non-negative")
	return nil
}

func (st *dslParseState) finish() error {
	assert.That(st != nil, "parser state must not be nil")
	for len(st.ops) > 0 {
		op := st.ops[len(st.ops)-1]
		st.ops = st.ops[:len(st.ops)-1]
		if op == tkLP {
			return fmt.Errorf("DSL syntax error: missing closing parenthesis ')'")
		}
		if err := combineDSLOp(&st.vals, op); err != nil {
			return err
		}
	}
	if len(st.vals) != 1 {
		return fmt.Errorf("DSL syntax error: incomplete expression")
	}
	return nil
}

// ParseDSL parses a DSL query string into an expression tree.
func ParseDSL(s string) (*astNode, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if len(s) > maxDSLLength {
		return nil, fmt.Errorf("DSL query exceeds maximum length (%d bytes)", maxDSLLength)
	}
	tokens, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	st := &dslParseState{expectExpr: true}
	for _, t := range tokens {
		if stepErr := st.step(t); stepErr != nil {
			return nil, stepErr
		}
	}
	assert.That(len(st.vals) == 1, "completed parse must yield one root node")
	return st.vals[0], nil
}

func fullTextColumns() []string {
	cols := []string{
		"domain", "root_domain", "ip", "url", "page_title",
		"icp", "service_name", "app_name", "app_description",
	}
	assert.That(len(cols) == 9, "full-text column list must have 9 entries")
	return cols
}

type whereBuilder struct {
	args []any
	base int
}

func (b *whereBuilder) next(v any) string {
	assert.That(b != nil, "where builder must not be nil")
	b.args = append(b.args, v)
	out := fmt.Sprintf("$%d", b.base+len(b.args))
	assert.That(strings.HasPrefix(out, "$"), "placeholder must start with dollar sign")
	return out
}

type buildFrame struct {
	node     *astNode
	expanded bool
}

func (b *whereBuilder) build(root *astNode) (string, error) {
	assert.That(b != nil, "where builder must not be nil")
	assert.That(root != nil, "root AST node must not be nil")
	stack := []buildFrame{{node: root}}
	var results []string
	for steps := 0; len(stack) > 0 && steps < maxDSLNodes; steps++ {
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if err := b.evalBuildFrame(frame, &stack, &results); err != nil {
			return "", err
		}
	}
	if len(stack) > 0 {
		return "", fmt.Errorf("DSL expression exceeds maximum node count")
	}
	if len(results) != 1 {
		return "", fmt.Errorf("DSL compilation produced %d clauses", len(results))
	}
	return results[0], nil
}

func (b *whereBuilder) evalBuildFrame(frame buildFrame, stack *[]buildFrame, results *[]string) error {
	assert.That(b != nil, "b must not be nil")
	assert.That(frame.node != nil, "frame.node must not be nil")
	assert.That(stack != nil, "stack must not be nil")
	assert.That(results != nil, "results must not be nil")
	n := frame.node
	switch n.kind {
	case "leaf":
		clause, err := b.buildLeaf(*n.expr)
		if err != nil {
			return err
		}
		*results = append(*results, clause)
		return nil
	case "and", "or":
		if !frame.expanded {
			*stack = append(*stack, buildFrame{node: n, expanded: true})
			for i := len(n.children) - 1; i >= 0; i-- {
				*stack = append(*stack, buildFrame{node: n.children[i]})
			}
			return nil
		}
		return combineBuiltClauses(n.kind, len(n.children), results)
	default:
		return fmt.Errorf("unknown node kind: %s", n.kind)
	}
}

func combineBuiltClauses(kind string, count int, results *[]string) error {
	assert.That(results != nil, "results slice pointer must not be nil")
	if count <= 0 || len(*results) < count {
		return fmt.Errorf("invalid DSL clause count")
	}
	start := len(*results) - count
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = "(" + (*results)[start+i] + ")"
	}
	*results = (*results)[:start]
	sep := " OR "
	if kind == "and" {
		sep = " AND "
	}
	*results = append(*results, strings.Join(parts, sep))
	assert.That(len(*results) == start+1, "combined clause must push one result")
	return nil
}

func (b *whereBuilder) buildLeaf(e Expr) (string, error) {
	assert.That(b != nil, "where builder must not be nil")
	f := strings.ToLower(e.Field)
	if f == "" {
		return b.buildBareTextLeaf(e.Value), nil
	}
	switch f {
	case "task_id":
		return b.buildInt64Leaf(f, e.Value, "%s = ANY(task_ids)")
	case "company_id":
		return b.buildInt64Leaf(f, e.Value, "company_id = %s")
	case "has_auth":
		return buildHasAuthLeaf(e)
	}
	if col, ok := knownNumericColumn(f); ok {
		return b.buildNumericLeaf(f, col, e)
	}
	if col, ok := knownArrayColumn(f); ok {
		return b.buildArrayLeaf(f, col, e)
	}
	if col, ok := knownStringColumn(f); ok {
		return b.buildStringLeaf(f, col, e)
	}
	return "", fmt.Errorf("unknown field: %s", f)
}

func (b *whereBuilder) buildBareTextLeaf(value string) string {
	assert.That(b != nil, "where builder must not be nil")
	p := b.next("%" + value + "%")
	cols := fullTextColumns()
	parts := make([]string, 0, len(cols)+2)
	for _, col := range cols {
		parts = append(parts, col+" ILIKE "+p)
	}
	parts = append(parts,
		"EXISTS (SELECT 1 FROM unnest(technologies) t(v) WHERE v ILIKE "+p+")",
		"EXISTS (SELECT 1 FROM unnest(bound_domains) t(v) WHERE v ILIKE "+p+")",
	)
	out := "(" + strings.Join(parts, " OR ") + ")"
	assert.That(out != "", "bare text SQL clause must not be empty")
	return out
}

func (b *whereBuilder) buildInt64Leaf(field, raw, format string) (string, error) {
	assert.That(b != nil, "b must not be nil")
	assert.That(field != "", "precondition failed: field != ''")
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return "", fmt.Errorf("%s requires an integer value: %s", field, raw)
	}
	out := fmt.Sprintf(format, b.next(n))
	assert.That(out != "", "int64 SQL clause must not be empty")
	return out, nil
}

func buildHasAuthLeaf(e Expr) (string, error) {
	if e.Op != "=" && e.Op != "==" {
		return "", fmt.Errorf("field has_auth does not support operator %s", e.Op)
	}
	switch strings.ToLower(e.Value) {
	case "true", "1", "yes":
		return "cardinality(auth) > 0", nil
	case "false", "0", "no":
		return "cardinality(auth) = 0", nil
	}
	return "", fmt.Errorf("has_auth requires true or false: %s", e.Value)
}

func (b *whereBuilder) buildNumericLeaf(field, col string, e Expr) (string, error) {
	assert.That(b != nil, "b must not be nil")
	assert.That(col != "", "precondition failed: col != ''")
	n, err := strconv.Atoi(e.Value)
	if err != nil {
		return "", fmt.Errorf("field %s requires an integer value: %s", field, e.Value)
	}
	op := e.Op
	if op == "==" {
		op = "="
	}
	if op != "=" && op != "!=" && op != ">" && op != ">=" && op != "<" && op != "<=" {
		return "", fmt.Errorf("field %s does not support operator %s", field, e.Op)
	}
	out := fmt.Sprintf("%s %s %s", col, op, b.next(n))
	assert.That(out != "", "numeric SQL clause must not be empty")
	return out, nil
}

func (b *whereBuilder) buildArrayLeaf(field, col string, e Expr) (string, error) {
	assert.That(b != nil, "b must not be nil")
	assert.That(col != "", "precondition failed: col != ''")
	switch e.Op {
	case "==":
		return b.next(e.Value) + " = ANY(" + col + ")", nil
	case "!=":
		return "NOT (" + b.next(e.Value) + " = ANY(" + col + "))", nil
	case "=":
		p := b.next("%" + e.Value + "%")
		return "EXISTS (SELECT 1 FROM unnest(" + col + ") t(v) WHERE v ILIKE " + p + ")", nil
	default:
		assert.That(e.Op != "=", "precondition failed: e.Op != '='")
		assert.That(e.Op != "==", "precondition failed: e.Op != '=='")
		assert.That(e.Op != "!=", "precondition failed: e.Op != '!='")
		return "", fmt.Errorf("array field %s does not support operator %s", field, e.Op)
	}
}

func (b *whereBuilder) buildStringLeaf(field, col string, e Expr) (string, error) {
	assert.That(b != nil, "b must not be nil")
	assert.That(col != "", "precondition failed: col != ''")
	switch e.Op {
	case "=":
		return col + " ILIKE " + b.next("%"+e.Value+"%"), nil
	case "==":
		return col + " = " + b.next(e.Value), nil
	case "!=":
		return col + " NOT ILIKE " + b.next("%"+e.Value+"%"), nil
	default:
		assert.That(e.Op != "=", "precondition failed: e.Op != '='")
		assert.That(e.Op != "==", "precondition failed: e.Op != '=='")
		assert.That(e.Op != "!=", "precondition failed: e.Op != '!='")
		return "", fmt.Errorf("string field %s does not support operator %s", field, e.Op)
	}
}

func buildDSLWhere(node *astNode) (clause string, args []any, err error) {
	return buildDSLWhereBase(node, 0)
}

func buildDSLWhereBase(node *astNode, base int) (clause string, args []any, err error) {
	assert.That(base >= 0, "placeholder base must be non-negative")
	if node == nil {
		return "1=1", nil, nil
	}
	b := &whereBuilder{base: base}
	clause, err = b.build(node)
	if err != nil {
		return "", nil, err
	}
	assert.That(clause != "", "compiled DSL WHERE clause must not be empty")
	return clause, b.args, nil
}

func tryParseFieldExpr(s string, pos int) (Expr, int, bool) {
	i := pos
	if i >= len(s) || !isIdentStart(s[i]) {
		return Expr{}, pos, false
	}
	for i < len(s) && isIdentChar(s[i]) {
		i++
	}
	field := strings.ToLower(s[pos:i])
	if !isKnownField(field) || i >= len(s) {
		return Expr{}, pos, false
	}
	var op string
	switch {
	case i+1 < len(s) && (s[i] == '=' || s[i] == '!' || s[i] == '>' || s[i] == '<') && s[i+1] == '=':
		op = s[i : i+2]
		i += 2
	case s[i] == '>' || s[i] == '<' || s[i] == '=':
		op = string(s[i])
		i++
	default:
		return Expr{}, pos, false
	}
	value, end := readToken(s, i)
	if end == i {
		return Expr{}, pos, false
	}
	assert.That(end > pos, "parsed field expression must advance cursor")
	return Expr{Field: field, Op: op, Value: value}, end, true
}

func readToken(s string, pos int) (token string, nextPos int) {
	if pos >= len(s) {
		return "", pos
	}
	if s[pos] == '"' {
		i := pos + 1
		for i < len(s) && s[i] != '"' {
			i++
		}
		val := s[pos+1 : i]
		if i < len(s) {
			i++
		}
		assert.That(i > pos, "quoted token must advance cursor")
		return val, i
	}
	i := pos
	for i < len(s) && !unicode.IsSpace(rune(s[i])) && s[i] != '(' && s[i] != ')' {
		i++
	}
	assert.That(i >= pos, "token cursor cannot move backward")
	return s[pos:i], i
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// ValidateDSL parses and compiles a DSL expression without a database call.
func ValidateDSL(dsl string) error {
	node, err := ParseDSL(dsl)
	if err != nil {
		return err
	}
	_, _, err = buildDSLWhere(node)
	return err
}

// CountDSL returns the number of assets that match a DSL expression and optional type.
func (s *AssetStore) CountDSL(dsl, typ string, taskID int64) (int, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	node, err := ParseDSL(dsl)
	if err != nil {
		return 0, err
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		return 0, err
	}
	where = "(" + where + ")"
	if typ != "" {
		args = append(args, typ)
		where += fmt.Sprintf(" AND type = $%d", len(args))
	}
	if taskID > 0 {
		args = append(args, taskID)
		where += fmt.Sprintf(" AND $%d = ANY(task_ids)", len(args))
	}
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err = s.db.queryRowBG("SELECT count(*) FROM assets WHERE "+where, args...).Scan(&n)
	return n, err
}

// QueryDSL executes a DSL query against the asset store.
func (s *AssetStore) QueryDSL(dsl, typ string, taskID int64, limit, offset int) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if limit <= 0 {
		limit = 50
	}
	assert.That(limit > 0, "query limit must be positive")
	if offset < 0 {
		offset = 0
	}
	node, err := ParseDSL(dsl)
	if err != nil {
		return nil, err
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		return nil, err
	}
	where = "(" + where + ")"
	if typ != "" {
		args = append(args, typ)
		where += fmt.Sprintf(" AND type = $%d", len(args))
	}
	if taskID > 0 {
		args = append(args, taskID)
		where += fmt.Sprintf(" AND $%d = ANY(task_ids)", len(args))
	}
	args = append(args, limit, offset)
	q := assetSelectCols + " WHERE " + where +
		fmt.Sprintf(" ORDER BY last_seen DESC, id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	assets, err = scanAssets(rows)
	if err != nil {
		return nil, err
	}
	if taskID > 0 {
		if hydErr := s.hydrateTaskAssetSources(taskID, assets); hydErr != nil {
			return nil, hydErr
		}
	}
	return assets, nil
}

// QueryDSLInScope runs a DSL query constrained by the task asset visibility policy.
func (s *AssetStore) QueryDSLInScope(dsl, typ string, taskID int64, limit, offset int) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if taskID <= 0 {
		return s.QueryDSL(dsl, typ, 0, limit, offset)
	}
	if limit <= 0 {
		limit = 50
	}
	assert.That(limit > 0, "query limit must be positive")
	if offset < 0 {
		offset = 0
	}
	node, err := ParseDSL(dsl)
	if err != nil {
		return nil, err
	}
	where, dslArgs, err := buildDSLWhereBase(node, 1)
	if err != nil {
		return nil, err
	}
	args := []any{taskID}
	args = append(args, dslArgs...)
	where = "(" + where + ")"
	if typ != "" {
		args = append(args, typ)
		where += fmt.Sprintf(" AND type = $%d", len(args))
	}
	where += " AND id IN (SELECT id FROM target)"
	args = append(args, limit, offset)
	q := `WITH ` + scopeTargetCTE + ` ` + assetSelectCols + " WHERE " + where +
		fmt.Sprintf(" ORDER BY last_seen DESC, id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	assets, err = scanAssets(rows)
	if err != nil {
		return nil, err
	}
	if hydErr := s.hydrateTaskAssetSources(taskID, assets); hydErr != nil {
		return nil, hydErr
	}
	return assets, nil
}

// GetByIDsInScope returns listed assets visible to taskID.
func (s *AssetStore) GetByIDsInScope(taskID int64, ids []int64) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if taskID <= 0 {
		return s.GetByIDs(ids)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, taskID)
	placeholders := make([]string, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, id)
	}
	q := `WITH ` + scopeTargetCTE + ` ` + assetSelectCols +
		" WHERE id IN (" + strings.Join(placeholders, ",") + ")" +
		" AND id IN (SELECT id FROM target) ORDER BY last_seen DESC, id DESC"
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	assets, err = scanAssets(rows)
	if err != nil {
		return nil, err
	}
	if hydErr := s.hydrateTaskAssetSources(taskID, assets); hydErr != nil {
		return nil, hydErr
	}
	return assets, nil
}
