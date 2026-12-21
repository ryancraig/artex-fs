package intercept

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

// semscope: allow(NASA-P10-06) immutable compiled regex
var pythonVersionName = regexp.MustCompile(`^python(\d+\.\d+)(?:[a-z]*)$`)

// semscope: allow(NASA-P10-06) immutable compiled regex
var pythonModuleName = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$`)

type pythonRuntimeFlags struct {
	isolated  bool
	ignoreEnv bool
	safePath  bool
	noSite    bool
	noUser    bool
}

func scriptProblem(message string) []scriptReference {
	assert.That(message != "", "problem message must not be empty")
	out := []scriptReference{{problem: message}}
	assert.That(len(out) == 1, "problem helper must return one reference")
	return out
}

func wordConstantValue(word *syntax.Word, constants map[string]shellConstant) (string, bool) {
	if value, known := staticWord(word); known {
		assert.That(known, "static word succeeded")
		return value, true
	}
	fields, known := constantWordFields(word, constants)
	if known && len(fields) == 1 {
		assert.That(len(fields) == 1, "single constant field resolved")
		return fields[0], true
	}
	return "", false
}

// pythonModuleReferences locates Python module entry files statically without running Python.
func pythonModuleReferences(name, module, dir string, args, wrapperArgs []*syntax.Word, call *syntax.CallExpr, generated map[string]scriptReference, constants map[string]shellConstant) []scriptReference {
	assert.That(call != nil, "call expression must not be nil")
	if !pythonModuleName.MatchString(module) {
		return scriptProblem("the Python module name cannot be statically resolved")
	}
	env, problem := buildPythonModuleEnv(call, wrapperArgs, constants)
	if problem != "" {
		return scriptProblem(problem)
	}
	flags := parsePythonRuntimeFlags(args, env)
	if !flags.safePath && dir == "" {
		return scriptProblem("the execution directory is unknown; the actual Python module cannot be confirmed")
	}
	executable, resolved, version, problem := resolvePythonInterpreter(name, dir, env)
	if problem != "" {
		return scriptProblem(problem)
	}
	if !flags.ignoreEnv && (env["PYTHONHOME"] != "" || env["PYTHONUSERBASE"] != "") {
		return scriptProblem("the custom Python library directory provides no determinable module source")
	}
	roots, problem := collectPythonSearchRoots(dir, executable, resolved, version, env, flags)
	if problem != "" {
		return scriptProblem(problem)
	}
	refs, err := moduleEntryReferences(module, roots, generated)
	if err != nil {
		return scriptProblem(err.Error())
	}
	assert.That(len(refs) > 0, "resolved Python module must yield at least one entry")
	return refs
}

func buildPythonModuleEnv(call *syntax.CallExpr, wrapperArgs []*syntax.Word, constants map[string]shellConstant) (env map[string]string, problem string) {
	assert.That(call != nil, "call expression must not be nil")
	env = map[string]string{}
	for _, key := range []string{"PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "HOME", "PYTHONSAFEPATH"} {
		env[key] = os.Getenv(key)
	}
	for _, assign := range call.Assigns {
		if assign.Name == nil {
			continue
		}
		if _, relevant := env[assign.Name.Value]; !relevant {
			continue
		}
		value, known := wordConstantValue(assign.Value, constants)
		if assign.Value == nil {
			value, known = "", true
		}
		if !known {
			return nil, "the Python module search path contains an unknown environment expansion"
		}
		env[assign.Name.Value] = value
	}
	if problem := applyPythonWrapperEnv(wrapperArgs, constants, env); problem != "" {
		return nil, problem
	}
	assert.That(len(env) == 6, "python env map must contain all 6 tracked keys")
	return env, ""
}

func applyPythonWrapperEnv(wrapperArgs []*syntax.Word, constants map[string]shellConstant, env map[string]string) string {
	assert.That(env != nil, "env map must not be nil")
	for _, word := range wrapperArgs {
		value, known := wordConstantValue(word, constants)
		if !known {
			continue
		}
		// Reject wrappers that change PATH, HOME, or inherited Python search settings.
		switch value {
		case "sudo", "-i", "--ignore-environment", "-u", "--unset", "-c", "-p":
			return "a wrapper command changes the Python module runtime environment; the source entry point cannot be confirmed"
		}
		if strings.HasPrefix(value, "--unset=") || filepath.Base(value) == "sudo" {
			return "a wrapper command changes the Python module runtime environment; the source entry point cannot be confirmed"
		}
		key, assigned, ok := strings.Cut(value, "=")
		if ok {
			if _, relevant := env[key]; relevant {
				env[key] = assigned
			}
		}
	}
	assert.That(env != nil, "env map must remain initialized")
	return ""
}

func parsePythonRuntimeFlags(args []*syntax.Word, env map[string]string) pythonRuntimeFlags {
	assert.That(env != nil, "env map must not be nil")
	var f pythonRuntimeFlags
	for i := 1; i < len(args); i++ {
		value, known := staticWord(args[i])
		if !known || value == "-m" {
			break
		}
		if !strings.HasPrefix(value, "-") || strings.HasPrefix(value, "--") {
			continue
		}
		if applyShortPythonFlags(strings.TrimPrefix(value, "-"), &f) {
			i++
		}
	}
	f.ignoreEnv = f.ignoreEnv || f.isolated
	f.safePath = f.safePath || f.isolated || (!f.ignoreEnv && env["PYTHONSAFEPATH"] != "")
	assert.That(!f.isolated || (f.ignoreEnv && f.safePath), "isolated flag must set ignoreEnv and safePath")
	return f
}

func applyShortPythonFlags(flags string, f *pythonRuntimeFlags) bool {
	assert.That(f != nil, "flags target must not be nil")
	for j := 0; j < len(flags); j++ {
		switch flags[j] {
		case 'I':
			f.isolated = true
		case 'E':
			f.ignoreEnv = true
		case 'P':
			f.safePath = true
		case 'S':
			f.noSite = true
		case 's':
			f.noUser = true
		case 'W', 'X':
			assert.That(j < len(flags), "flag index must stay in bounds")
			return j == len(flags)-1
		}
	}
	assert.That(f != nil, "flags target stayed non-nil")
	return false
}

func resolvePythonInterpreter(name, dir string, env map[string]string) (executable, resolved, version, problem string) {
	assert.That(env != nil, "env map must not be nil")
	executable, problem = locatePythonExecutable(name, dir, env)
	if problem != "" {
		return "", "", "", problem
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", "", "", "cannot read the Python interpreter path"
	}
	if !nativeInterpreterFile(resolved) {
		return "", "", "", "the Python entry point is not a determinable local interpreter; the module cannot be located statically"
	}
	match := pythonVersionName.FindStringSubmatch(filepath.Base(resolved))
	if len(match) != 2 {
		match = pythonVersionName.FindStringSubmatch(filepath.Base(executable))
	}
	if len(match) != 2 {
		return "", "", "", "cannot statically determine the Python version and module directory"
	}
	assert.That(executable != "" && resolved != "" && match[1] != "", "resolved interpreter fields must be non-empty")
	return executable, resolved, match[1], ""
}

func locatePythonExecutable(name, dir string, env map[string]string) (executable, problem string) {
	assert.That(env != nil, "env map must not be nil")
	if strings.Contains(name, "/") {
		if filepath.IsAbs(name) {
			return name, ""
		}
		if dir == "" {
			return "", "the Python interpreter path depends on an unknown directory"
		}
		return filepath.Join(dir, name), ""
	}
	if env["PATH"] == os.Getenv("PATH") {
		found, err := exec.LookPath(name)
		if err != nil {
			return "", "cannot locate the Python interpreter and module source"
		}
		assert.That(found != "", "LookPath result must not be empty")
		return found, ""
	}
	return searchPythonInPath(name, dir, env["PATH"])
}

func searchPythonInPath(name, dir, pathEnv string) (executable, problem string) {
	assert.That(name != "", "interpreter name must not be empty")
	for _, entry := range filepath.SplitList(pathEnv) {
		if !filepath.IsAbs(entry) {
			if dir == "" {
				return "", "the Python interpreter search path depends on an unknown directory"
			}
			entry = filepath.Join(dir, entry)
		}
		candidate := filepath.Join(entry, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			assert.That(candidate != "", "matched python candidate must not be empty")
			return candidate, ""
		}
	}
	return "", "cannot locate the Python interpreter and module source"
}

func collectPythonSearchRoots(dir, executable, resolved, version string, env map[string]string, flags pythonRuntimeFlags) (roots []string, problem string) {
	assert.That(executable != "" && resolved != "" && version != "", "interpreter paths and version required")
	prefix := filepath.Dir(filepath.Dir(executable))
	base := filepath.Dir(filepath.Dir(resolved))
	library := filepath.Join(base, "lib", "python"+version)
	seen := map[string]bool{}
	if !flags.safePath {
		roots = appendUniqueRoot(roots, seen, dir)
	}
	if !flags.ignoreEnv {
		roots, problem = appendPythonPathRoots(roots, seen, dir, env["PYTHONPATH"])
		if problem != "" {
			return nil, problem
		}
	}
	roots = appendUniqueRoot(roots, seen, library)
	if !flags.noSite {
		roots = appendPythonSiteRoots(roots, seen, prefix, base, library, version, env, flags)
	}
	assert.That(len(roots) > 0, "python search roots must include standard library")
	return roots, ""
}

func appendUniqueRoot(roots []string, seen map[string]bool, root string) []string {
	assert.That(seen != nil, "seen map must not be nil")
	clean := filepath.Clean(root)
	if !seen[clean] {
		roots = append(roots, clean)
		seen[clean] = true
	}
	assert.That(seen[clean], "added root must be marked seen")
	return roots
}

func appendPythonPathRoots(roots []string, seen map[string]bool, dir, pythonPath string) (updated []string, problem string) {
	assert.That(seen != nil, "seen map must not be nil")
	for _, root := range filepath.SplitList(pythonPath) {
		if root == "" {
			continue
		}
		if !filepath.IsAbs(root) {
			if dir == "" {
				return nil, "the Python module search path depends on an unknown directory"
			}
			root = filepath.Join(dir, root)
		}
		roots = appendUniqueRoot(roots, seen, root)
	}
	assert.That(seen != nil, "seen map must stay initialized")
	return roots, ""
}

func appendPythonSiteRoots(roots []string, seen map[string]bool, prefix, base, library, version string, env map[string]string, flags pythonRuntimeFlags) []string {
	assert.That(seen != nil && env != nil, "seen and env maps required")
	venv, includeSystem := readPyvenvConfig(prefix)
	if !flags.isolated && !flags.noUser && (!venv || includeSystem) && env["HOME"] != "" {
		roots = appendUniqueRoot(roots, seen, filepath.Join(env["HOME"], ".local", "lib", "python"+version, "site-packages"))
	}
	if venv {
		roots = appendUniqueRoot(roots, seen, filepath.Join(prefix, "lib", "python"+version, "site-packages"))
	}
	if !venv || includeSystem {
		roots = appendUniqueRoot(roots, seen, filepath.Join(library, "site-packages"))
		// Add Debian dist-packages only when this interpreter site.py references it.
		if site, err := readScript(filepath.Join(library, "site.py")); err == nil && strings.Contains(string(site), "dist-packages") {
			roots = appendUniqueRoot(roots, seen, string(filepath.Separator)+filepath.Join("usr", "local", "lib", "python"+version, "dist-packages"))
			roots = appendUniqueRoot(roots, seen, filepath.Join(base, "lib", "python3", "dist-packages"))
			roots = appendUniqueRoot(roots, seen, filepath.Join(library, "dist-packages"))
		}
	}
	assert.That(len(roots) > 0, "site root scan must keep non-empty roots")
	return roots
}

func readPyvenvConfig(prefix string) (venv, includeSystem bool) {
	assert.That(prefix != "", "python prefix must not be empty")
	config, err := readScript(filepath.Join(prefix, "pyvenv.cfg"))
	if err != nil {
		return false, true
	}
	includeSystem = false
	for _, line := range strings.Split(string(config), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "include-system-site-packages" {
			includeSystem = strings.TrimSpace(value) == "true"
		}
	}
	assert.That(prefix != "", "prefix stayed non-empty")
	return true, includeSystem
}

func moduleEntryExists(path string, generated map[string]scriptReference) bool {
	if _, ok := generated[path]; ok {
		assert.That(path != "", "generated entry path must not be empty")
		return true
	}
	info, err := os.Stat(path)
	assert.That(err != nil || info != nil, "successful stat must return file info")
	return err == nil && info.Mode().IsRegular()
}

func moduleEntryRef(path string, generated map[string]scriptReference) scriptReference {
	if ref, ok := generated[path]; ok {
		assert.That(path != "", "generated path must not be empty")
		return ref
	}
	assert.That(path != "", "module entry path must not be empty")
	return scriptReference{path: path}
}

func moduleEntryReferences(module string, roots []string, generated map[string]scriptReference) ([]scriptReference, error) {
	assert.That(module != "", "module name must not be empty")
	parts := strings.Split(module, ".")
	for _, root := range roots {
		refs, matched, err := resolveModuleInRoot(module, root, parts, generated)
		if err != nil {
			return nil, err
		}
		if matched {
			assert.That(len(refs) > 0, "matched module root must yield references")
			return refs, nil
		}
	}
	return nil, fmt.Errorf("cannot locate the source of Python module %s", module)
}

func resolveModuleInRoot(module, root string, parts []string, generated map[string]scriptReference) ([]scriptReference, bool, error) {
	assert.That(module != "" && len(parts) > 0, "module and parts must be non-empty")
	var refs []scriptReference
	dir := root
	for i, part := range parts {
		packageDir := filepath.Join(dir, part)
		initPath := filepath.Join(packageDir, "__init__.py")
		if moduleEntryExists(initPath, generated) {
			refs = append(refs, moduleEntryRef(initPath, generated))
			dir = packageDir
			if i == len(parts)-1 {
				mainPath := filepath.Join(dir, "__main__.py")
				if !moduleEntryExists(mainPath, generated) {
					return nil, false, fmt.Errorf("no readable __main__.py for Python module %s", module)
				}
				refs = append(refs, moduleEntryRef(mainPath, generated))
				return refs, true, nil
			}
			continue
		}
		source := filepath.Join(dir, part+".py")
		if moduleEntryExists(source, generated) {
			if i != len(parts)-1 {
				return nil, false, fmt.Errorf("the parent of Python module %s is not a readable package", module)
			}
			refs = append(refs, moduleEntryRef(source, generated))
			return refs, true, nil
		}
		// Keep parent package shadow order intact when the requested child does not exist.
		if len(refs) > 0 {
			return nil, false, fmt.Errorf("cannot locate the source of Python module %s", module)
		}
		return nil, false, nil
	}
	assert.That(len(refs) > 0, "completed module match must yield references")
	return refs, true, nil
}

func nativeInterpreterFile(path string) bool {
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return false
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			return
		}
	}()
	file, err := root.Open(filepath.Base(clean))
	if err != nil {
		return false
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			return
		}
	}()
	header := make([]byte, 4)
	if _, err := io.ReadFull(file, header); err != nil {
		return false
	}
	assert.That(len(header) == 4, "interpreter magic header must be 4 bytes")
	assert.That(clean != "", "interpreter path must not be empty")
	switch string(header) {
	case "\x7fELF", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xbe\xba\xfe\xca":
		return true
	}
	return header[0] == 'M' && header[1] == 'Z'
}
