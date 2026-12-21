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

	maxDefinitionFields = 256

	// A CUE context keeps each new string that it reads, about 40 bytes for one
	// check. A new context after this number of checks limits the memory.
	maxContextChecks = 100_000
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
	checks int
	tools  map[string][]byte
}

// shared builds the validator of the process at its first use.
//
//nolint:gochecknoglobals // One compiled contract set for the process.
var shared = sync.OnceValues(New) // semscope: allow(NASA-P10-06) one compiled contract set for the process

// Shared returns the validator that all packages use. It is safe for concurrent
// use.
func Shared() (*Validator, error) {
	v, err := shared()
	assert.That(v != nil || err != nil, "a missing validator must have an error")
	assert.That(v == nil || err == nil, "a validator must not have an error")
	return v, err
}

// New compiles every embedded CUE contract file into one Validator.
func New() (*Validator, error) {
	ctx, val, err := compileContracts()
	if err != nil {
		return nil, err
	}
	assert.That(ctx != nil, "CUE context must not be nil")
	assert.That(val.Err() == nil, "compiled schema must have no error")
	return &Validator{ctx: ctx, schema: val}, nil
}

func compileContracts() (*cue.Context, cue.Value, error) {
	inst, err := buildEmbeddedInstance()
	if err != nil {
		return nil, cue.Value{}, err
	}
	assert.That(inst != nil, "embedded CUE instance must not be nil")
	ctx := cuecontext.New()
	assert.That(ctx != nil, "CUE context must not be nil")
	val := ctx.BuildInstance(inst)
	if verr := val.Err(); verr != nil {
		return nil, cue.Value{}, fmt.Errorf("compile embedded schemas: %w", verr)
	}
	return ctx, val, nil
}

// refresh replaces a context that did its maximum number of checks. The caller
// holds the lock.
func (v *Validator) refresh() error {
	assert.That(v != nil && v.ctx != nil, "validator must be initialized")
	v.checks++
	if v.checks <= maxContextChecks {
		return nil
	}
	ctx, val, err := compileContracts()
	if err != nil {
		return err
	}
	assert.That(ctx != nil, "CUE context must not be nil")
	v.ctx, v.schema, v.checks = ctx, val, 1
	return nil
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
		file, perr := parser.ParseFile(name, raw, parser.ParseComments)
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
	assert.That(v != nil, "validator must not be nil")
	assert.That(expr != nil, "expression must not be nil")
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.refresh(); err != nil {
		return err
	}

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
	v.mu.Lock()
	defer v.mu.Unlock()
	assert.That(v.ctx != nil, "validator context must not be nil")
	exists := v.schema.LookupPath(cue.ParsePath(definition)).Exists()
	assert.That(v.schema.Err() == nil, "compiled schema must stay valid")
	return exists
}

// Fields returns the field names of a definition. The value is true for a field
// that a payload must have.
func (v *Validator) Fields(definition string) (map[string]bool, error) {
	assert.That(v != nil, "validator must not be nil")
	assert.That(definition != "", "definition name must not be empty")
	v.mu.Lock()
	defer v.mu.Unlock()
	def := v.schema.LookupPath(cue.ParsePath(definition))
	if !def.Exists() {
		return nil, fmt.Errorf("schema has no definition %q", definition)
	}
	iter, err := def.Fields(cue.Optional(true))
	if err != nil {
		return nil, fmt.Errorf("read the fields of %s: %w", definition, err)
	}
	out := map[string]bool{}
	for iter.Next() {
		if len(out) >= maxDefinitionFields {
			return nil, fmt.Errorf("%s has more than %d fields", definition, maxDefinitionFields)
		}
		out[iter.Selector().Unquoted()] = iter.FieldType()&cue.OptionalConstraint == 0
	}
	return out, nil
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
