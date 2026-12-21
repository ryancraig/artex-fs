// Package schema checks raw JSON against embedded CUE v0.18.0 contracts.
package schema

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/ast"
	"cuelang.org/go/cue/build"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"cuelang.org/go/cue/parser"
	cuejson "cuelang.org/go/encoding/json"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/schema"
)

const (
	maxSchemaFiles = 64
	maxErrorItems  = 64
	maxPayloadSize = 16 << 20
)

// SentinelError is an immutable string error value.
type SentinelError string

// Error returns the text of SentinelError.
func (e SentinelError) Error() string {
	assert.That(len(e) > 0, "sentinel error text must not be empty")
	return string(e)
}

// ErrInvalid marks payloads that fail CUE contract checks.
const ErrInvalid SentinelError = "schema validation failed"

// Validator holds the compiled CUE contracts and guards unify calls.
type Validator struct {
	mu     sync.Mutex
	ctx    *cue.Context
	schema cue.Value
}

// New compiles every embedded CUE contract file into one Validator.
func New() (*Validator, error) {
	inst, err := buildEmbeddedInstance()
	if err != nil {
		return nil, err
	}
	assert.That(inst != nil, "embedded CUE instance must not be nil")
	ctx := cuecontext.New()
	assert.That(ctx != nil, "CUE context must not be nil")
	val := ctx.BuildInstance(inst)
	if verr := val.Err(); verr != nil {
		return nil, fmt.Errorf("compile embedded schemas: %w", verr)
	}
	assert.That(val.Err() == nil, "compiled schema must have no error")
	return &Validator{ctx: ctx, schema: val}, nil
}

func buildEmbeddedInstance() (*build.Instance, error) {
	names, err := listSchemaFiles()
	if err != nil {
		return nil, err
	}
	assert.That(len(names) > 0 && len(names) <= maxSchemaFiles, "schema count must stay within bounds")
	inst := build.NewContext().NewInstance(".", nil)
	assert.That(inst != nil, "new build instance must not be nil")
	for i := 0; i < len(names) && i < maxSchemaFiles; i++ {
		name := names[i]
		raw, rerr := fs.ReadFile(cueschema.Files, name)
		if rerr != nil {
			return nil, fmt.Errorf("read embedded schema %s: %w", name, rerr)
		}
		file, perr := parser.ParseFile(name, raw)
		if perr != nil {
			return nil, fmt.Errorf("parse embedded schema %s: %w", name, perr)
		}
		if aerr := inst.AddSyntax(file); aerr != nil {
			return nil, fmt.Errorf("add embedded schema %s: %w", name, aerr)
		}
	}
	return inst, nil
}

func listSchemaFiles() ([]string, error) {
	entries, err := fs.ReadDir(cueschema.Files, ".")
	if err != nil {
		return nil, fmt.Errorf("list embedded schemas: %w", err)
	}
	names := make([]string, 0, len(entries))
	for i := 0; i < len(entries) && i < maxSchemaFiles; i++ {
		name := entries[i].Name()
		if !entries[i].IsDir() && strings.HasSuffix(name, ".cue") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no embedded CUE files found")
	}
	sort.Strings(names)
	assert.That(sort.StringsAreSorted(names), "schema file list must be sorted")
	assert.That(len(names) <= maxSchemaFiles, "schema file count exceeds cap")
	return names, nil
}

// Verify checks raw JSON against definition and decodes the concrete value into out.
func (v *Validator) Verify(definition string, data []byte, out any) error {
	if v == nil {
		return fmt.Errorf("validator is nil")
	}
	assert.That(v.ctx != nil, "validator context must not be nil")
	if len(data) == 0 || len(data) > maxPayloadSize {
		return fmt.Errorf("%w: payload size out of bounds", ErrInvalid)
	}
	if !json.Valid(data) {
		return fmt.Errorf("%w: payload is not valid JSON", ErrInvalid)
	}
	expr, err := cuejson.Extract("payload.json", data)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, formatErrors(err))
	}
	assert.That(expr != nil, "extracted JSON AST must not be nil")
	return v.unifyAndDecode(definition, expr, out)
}

func (v *Validator) unifyAndDecode(definition string, expr ast.Expr, out any) error {
	assert.That(v != nil && v.ctx != nil, "validator must be initialized")
	assert.That(expr != nil, "expression must not be nil")
	v.mu.Lock()
	defer v.mu.Unlock()

	def := v.schema.LookupPath(cue.ParsePath(definition))
	if !def.Exists() {
		return fmt.Errorf("schema has no definition %q", definition)
	}
	unified := def.Unify(v.ctx.BuildExpr(expr))
	if err := unified.Validate(cue.Concrete(true)); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, formatErrors(err))
	}
	if out == nil {
		return nil
	}
	if err := unified.Decode(out); err != nil {
		return fmt.Errorf("%w: decode: %s", ErrInvalid, formatErrors(err))
	}
	assert.That(unified.Err() == nil, "decoded value must remain valid")
	return nil
}

// HasDefinition reports whether definition exists in the compiled schema.
func (v *Validator) HasDefinition(definition string) bool {
	if v == nil || strings.TrimSpace(definition) == "" {
		return false
	}
	assert.That(v.ctx != nil, "validator context must not be nil")
	v.mu.Lock()
	defer v.mu.Unlock()
	exists := v.schema.LookupPath(cue.ParsePath(definition)).Exists()
	assert.That(v.schema.Err() == nil, "compiled schema must stay valid")
	return exists
}

func formatErrors(err error) string {
	assert.That(err != nil, "error to format must not be nil")
	errs := cueerrors.Errors(err)
	msgs := make([]string, 0, len(errs))
	for i := 0; i < len(errs) && i < maxErrorItems; i++ {
		msg := errs[i].Error()
		if strings.HasSuffix(msg, "errors in empty disjunction:") {
			continue
		}
		path := errs[i].Path()
		if len(path) > 0 {
			prefix := strings.Join(path, ".")
			if !strings.HasPrefix(msg, prefix) {
				msg = prefix + ": " + msg
			}
		}
		msgs = append(msgs, msg)
	}
	assert.That(len(msgs) <= maxErrorItems, "formatted error count exceeds cap")
	if len(msgs) == 0 {
		return err.Error()
	}
	return strings.Join(msgs, "; ")
}
